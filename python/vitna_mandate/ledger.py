"""Transactional spend ledger with path-walk accounting and circuit breakers (spec section 10)."""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Sequence

from .breakers import BreakerConfig, BreakerInput, BreakerVerdict, DEFAULT_BREAKERS, evaluate_breakers
from .canonical import canonical_json, sha256_hex
from .duration import parse_duration
from .errors import ErrorCode
from .money import Money, from_scaled, to_scaled
from .quote import is_quote_hash
from .store import IdempotencyRecord, MandateNode, Reservation, SpendEvent, SqliteStore, SqliteTx
from .uri import canonicalize_uri, host_of_uri
from .verify import verify_chain


@dataclass(frozen=True)
class ReserveResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    spend_id: Optional[str] = None
    expires_at: Optional[int] = None
    effective: Optional[dict[str, Any]] = None
    alerts: list[BreakerVerdict] = field(default_factory=list)


def _sha256_ascii(s: str) -> str:
    return f"sha256:{hashlib.sha256(s.encode('ascii')).hexdigest()}"


def _materialize(
    tx: SqliteTx,
    link: Mapping[str, Any],
    parent: Optional[str],
    root: str,
    token_hash: str,
) -> MandateNode:
    cav = link["cav"]
    budget = cav.get("max_total")
    return MandateNode(
        jti=link["jti"],
        parent=parent,
        root=root,
        issuer=link["iss"],
        token_hash=token_hash,
        budget_scaled=None if budget is None else to_scaled(budget),
        currency=(budget["cur"] if budget is not None else cav.get("currency")),
        spent_scaled=0,
        rate=cav.get("rate"),
        rate_events=[],
        revoked=tx.is_revoked(root, link["jti"]),
        status_idx=link.get("st"),
        exp=int(link["exp"]),
    )


class Ledger:
    """Authoritative spend ledger backed by `SqliteStore`."""

    def __init__(
        self,
        *,
        url: str,
        store: SqliteStore,
        is_trusted_root_issuer: Callable[[str], bool],
        breakers: BreakerConfig = DEFAULT_BREAKERS,
        spend_ttl_seconds: int = 60,
        idempotency_ttl_seconds: int = 86400,
        clock: Optional[Callable[[], int]] = None,
        resolve_key: Optional[Callable[[str], Optional[dict[str, str]]]] = None,
    ) -> None:
        self.url = url
        self.store = store
        self._is_trusted_root_issuer = is_trusted_root_issuer
        self._breakers = breakers
        self._spend_ttl_seconds = spend_ttl_seconds
        self._idempotency_ttl_seconds = idempotency_ttl_seconds
        self._clock = clock or (lambda: int(time.time()))
        self._resolve_key = resolve_key

    def reserve(
        self,
        *,
        tokens: Sequence[str],
        request: Mapping[str, Any],
        presenter_jkt: Optional[str] = None,
        quote_id: Optional[str] = None,
        quote_hash: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> ReserveResult:
        """Verify chain, evaluate breakers, and atomically debit every ancestor node."""
        now = self._clock()
        verified = verify_chain(
            list(tokens),
            now=now,
            request=request,
            ledger=self.url,
            is_trusted_root_issuer=self._is_trusted_root_issuer,
            resolve_key=self._resolve_key,
            presenter_jkt=presenter_jkt,
        )
        if not verified.ok:
            return ReserveResult(ok=False, code=verified.code, detail=verified.detail)

        assert verified.links is not None and verified.path is not None
        assert verified.effective is not None and verified.leaf is not None and verified.chain_hash is not None

        uri = canonicalize_uri(request.get("resource"))
        host = None if uri is None else host_of_uri(uri)
        if uri is None or host is None:
            return ReserveResult(
                ok=False,
                code="resource_not_covered",
                detail="uncanonicalizable resource",
            )

        if quote_hash is not None and not is_quote_hash(quote_hash):
            return ReserveResult(ok=False, code="chain_invalid", detail="malformed quote_hash")

        amount = request["amount"]
        amount_scaled = to_scaled(amount)
        currency = amount["cur"]
        task_id = request.get("taskId") if "taskId" in request else request.get("task_id")
        links = verified.links
        path = verified.path
        effective = verified.effective
        root = path[0]
        spend_id = f"spn_{uuid.uuid4().hex}"

        req_hash: Optional[str] = None
        if idempotency_key is not None:
            req_hash = sha256_hex(
                canonical_json(
                    [list(tokens), dict(request), quote_id, quote_hash]
                )
            )

        def _tx(tx: SqliteTx) -> ReserveResult:
            if idempotency_key is not None:
                seen = tx.get_idempotent(idempotency_key)
                if seen is not None:
                    if seen.request_hash != req_hash:
                        return ReserveResult(
                            ok=False,
                            code="chain_invalid",
                            detail=f"idempotency key {idempotency_key} was already used for a different request",
                        )
                    r = seen.response
                    return ReserveResult(
                        ok=r["ok"],
                        code=r.get("code"),
                        detail=r.get("detail"),
                        spend_id=r.get("spend_id"),
                        expires_at=r.get("expires_at"),
                        effective=r.get("effective"),
                        alerts=[BreakerVerdict(**a) for a in r.get("alerts", [])],
                    )

            outcome = self._reserve_body(
                tx,
                tokens=tokens,
                links=links,
                path=path,
                root=root,
                effective=effective,
                leaf=verified.leaf,
                c_hash=verified.chain_hash,
                uri=uri,
                host=host,
                amount=amount,
                amount_scaled=amount_scaled,
                currency=currency,
                task_id=task_id,
                spend_id=spend_id,
                quote_id=quote_id,
                quote_hash=quote_hash,
                now=now,
            )

            if idempotency_key is not None and req_hash is not None:
                tx.put_idempotent(
                    IdempotencyRecord(
                        key=idempotency_key,
                        request_hash=req_hash,
                        response={
                            "ok": outcome.ok,
                            "code": outcome.code,
                            "detail": outcome.detail,
                            "spend_id": outcome.spend_id,
                            "expires_at": outcome.expires_at,
                            "effective": outcome.effective,
                            "alerts": [
                                {"name": a.name, "severity": a.severity, "detail": a.detail}
                                for a in outcome.alerts
                            ],
                        },
                        created_at=now,
                        expires_at=now + self._idempotency_ttl_seconds,
                    )
                )
            return outcome

        return self.store.transact(_tx)

    def _reserve_body(
        self,
        tx: SqliteTx,
        *,
        tokens: Sequence[str],
        links: list[dict[str, Any]],
        path: list[str],
        root: str,
        effective: dict[str, Any],
        leaf: dict[str, Any],
        c_hash: str,
        uri: str,
        host: str,
        amount: Mapping[str, str],
        amount_scaled: int,
        currency: str,
        task_id: Optional[str],
        spend_id: str,
        quote_id: Optional[str],
        quote_hash: Optional[str],
        now: int,
    ) -> ReserveResult:
        locked = tx.lock_path(path)
        nodes: list[MandateNode] = []
        for i, link in enumerate(links):
            tok_hash = _sha256_ascii(tokens[i])
            existing = locked[i]
            if existing is not None:
                if existing.token_hash != tok_hash:
                    return ReserveResult(
                        ok=False,
                        code="chain_invalid",
                        detail=f"jti {link['jti']} already recorded with different content",
                    )
                nodes.append(existing)
            else:
                parent_jti = None if i == 0 else links[i - 1]["jti"]
                nodes.append(_materialize(tx, link, parent_jti, root, tok_hash))

        for n in nodes:
            if n.revoked:
                return ReserveResult(
                    ok=False,
                    code="mandate_revoked",
                    detail=f"mandate {n.jti} is revoked",
                )

        for n in nodes:
            if n.currency is not None and n.currency != currency:
                return ReserveResult(
                    ok=False,
                    code="currency_mismatch",
                    detail=f"mandate {n.jti} is denominated in {n.currency}, request is {currency}",
                )

        binding_remaining: Optional[int] = None
        for n in nodes:
            if n.budget_scaled is None:
                continue
            rem = n.budget_scaled - n.spent_scaled
            if rem < amount_scaled:
                return ReserveResult(
                    ok=False,
                    code="budget_exhausted",
                    detail=f"mandate {n.jti} has {from_scaled(max(rem, 0), currency).amt} remaining",
                )
            if binding_remaining is None or rem < binding_remaining:
                binding_remaining = rem

        for n in nodes:
            if n.rate is None:
                continue
            window_sec = parse_duration(n.rate["per"])
            if window_sec is None:
                return ReserveResult(
                    ok=False,
                    code="chain_invalid",
                    detail=f"bad rate window on {n.jti}",
                )
            since = now - int(window_sec)
            recent = [t for t in n.rate_events if t >= since]
            if len(recent) + 1 > n.rate["n"]:
                return ReserveResult(
                    ok=False,
                    code="rate_exceeded",
                    detail=f"mandate {n.jti} at {len(recent)}/{n.rate['n']} per {n.rate['per']}",
                )

        step_up = effective.get("step_up")
        if step_up is not None and amount_scaled > to_scaled(step_up["over"]):
            return ReserveResult(
                ok=False,
                code="step_up_required",
                detail=f"amount exceeds step-up threshold of {step_up['over']['amt']} {step_up['over']['cur']}",
            )

        verdicts = evaluate_breakers(
            tx,
            self._breakers,
            BreakerInput(
                root=root,
                host=host,
                task_id=task_id,
                amount_scaled=amount_scaled,
                remaining_scaled=binding_remaining,
                now=now,
            ),
        )
        blocking = [v for v in verdicts if v.severity == "block"]
        if blocking:
            return ReserveResult(
                ok=False,
                code="breaker_tripped",
                detail="; ".join(f"{v.name}: {v.detail}" for v in blocking),
                alerts=verdicts,
            )

        for n in nodes:
            n.spent_scaled += amount_scaled
            if n.rate is not None:
                window_sec = int(parse_duration(n.rate["per"]) or 0)
                n.rate_events = [t for t in n.rate_events if t >= now - window_sec] + [now]
            tx.put_node(n)

        tx.append_history(root, SpendEvent(ts=now, amount_scaled=amount_scaled))
        if task_id is not None:
            tx.add_task_total(task_id, amount_scaled)
        tx.mark_merchant(root, host)

        expires_at = now + self._spend_ttl_seconds
        reservation = Reservation(
            id=spend_id,
            path=list(path),
            root=root,
            agent=leaf["sub"],
            task_id=task_id,
            merchant=host,
            resource=uri,
            amount=dict(amount),
            amount_scaled=amount_scaled,
            settle=effective.get("settle", "immediate"),
            chain_hash=c_hash,
            status="reserved",
            created_at=now,
            expires_at=expires_at,
            quote_id=quote_id,
            quote_hash=quote_hash,
        )
        tx.put_reservation(reservation)

        return ReserveResult(
            ok=True,
            spend_id=spend_id,
            expires_at=expires_at,
            effective=effective,
            alerts=verdicts,
        )

    def settle(self, spend_id: str, *, rail_name: Optional[str] = None, rail_ref: Optional[str] = None) -> bool:
        """Mark a reserved spend as settled atomically."""

        def _tx(tx: SqliteTx) -> bool:
            res = tx.get_reservation(spend_id)
            if res is None or res.status not in ("reserved", "settling"):
                return False
            res.status = "settled"
            if rail_name is not None:
                res.rail_name = rail_name
            if rail_ref is not None:
                res.rail_ref = rail_ref
            tx.put_reservation(res)
            return True

        return self.store.transact(_tx)

    def refund(self, spend_id: str, reason: str = "refunded") -> bool:
        """Refund a reservation's budget along the path without crediting rate counters."""

        def _tx(tx: SqliteTx) -> bool:
            res = tx.get_reservation(spend_id)
            if res is None or res.status not in ("reserved", "settling"):
                return False
            nodes = tx.lock_path(res.path)
            for node in nodes:
                if node is None:
                    continue
                node.spent_scaled = max(0, node.spent_scaled - res.amount_scaled)
                tx.put_node(node)
            res.status = "refunded"
            res.refund_reason = reason
            tx.put_reservation(res)
            return True

        return self.store.transact(_tx)

    def revoke(self, root: str, jti: str) -> None:
        """Durably revoke a mandate jti under root (pre-emptively or after materialization)."""
        now = self._clock()

        def _tx(tx: SqliteTx) -> None:
            tx.put_revocation(root, jti, now)
            node = tx.get_node(jti)
            if node is not None and node.root == root:
                node.revoked = True
                tx.put_node(node)

        self.store.transact(_tx)

    def set_global_kill(self, root: str, on: bool) -> None:
        self.store.transact(lambda tx: tx.set_killed(root, on))

    def remaining(self, jti: str) -> Optional[Money]:
        node = self.store.read(lambda tx: tx.get_node(jti))
        if node is None or node.budget_scaled is None or node.currency is None:
            return None
        return from_scaled(max(0, node.budget_scaled - node.spent_scaled), node.currency)

    def reservation(self, spend_id: str) -> Optional[Reservation]:
        return self.store.read(lambda tx: tx.get_reservation(spend_id))
