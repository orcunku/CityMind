"""Persistent storage for human-approved CITYMIND actions."""

import sqlite3

from citymind.actions.audit import record_action_event
from citymind.audit.schemas import AuditEventType
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone
from uuid import UUID

from citymind.actions.schemas import ActionProposal, ActionType, HumanApproval
from citymind.actions.policy import validate_proposal_policy
from citymind.runtime.context import ensure_active
from citymind.runtime.sqlite import fence_sqlite_write, write_transaction

from citymind.memory.database import (
    DEFAULT_DB_PATH,
    initialize_database,
)


def _connect(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> sqlite3.Connection:
    """Open a connection with foreign key enforcement."""
    ensure_active()
    connection = sqlite3.connect(db_path)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA recursive_triggers = ON")
        connection.row_factory = sqlite3.Row
        return connection
    except BaseException:
        connection.close()
        raise


def initialize_action_repository(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    """Initialize persistent action storage."""
    initialize_database(db_path)

    with closing(_connect(db_path)) as connection:
        with write_transaction(connection, immediate=True):
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_proposals (
                    proposal_id TEXT PRIMARY KEY NOT NULL,
                    incident_id INTEGER NOT NULL,
                    action_type TEXT NOT NULL CHECK (
                        action_type IN (
                            'request_human_review',
                            'request_additional_data'
                        )
                    ),
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN (
                            'pending', 'approved', 'rejected',
                            'expired', 'executed', 'blocked',
                            'failed'
                        )),
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(id)
                        ON DELETE RESTRICT
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS human_approvals (
                    proposal_id TEXT PRIMARY KEY NOT NULL,
                    decision TEXT NOT NULL CHECK (
                        decision IN ('approve', 'reject')
                    ),
                    operator_id TEXT NOT NULL CHECK (
                        length(trim(operator_id)) BETWEEN 1 AND 128
                    ),
                    decided_at TEXT NOT NULL,
                    FOREIGN KEY (proposal_id)
                        REFERENCES action_proposals(proposal_id)
                        ON DELETE RESTRICT
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    proposal_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    previous_status TEXT,
                    new_status TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    details TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    FOREIGN KEY (proposal_id)
                        REFERENCES action_proposals(proposal_id)
                        ON DELETE RESTRICT
                )
                """
            )


            _install_proposal_guard(connection)
            _install_audit_guards(connection)




def _validate_proposal(
    proposal: ActionProposal,
) -> ActionProposal:
    """Revalidate and normalize a proposal before persistence."""
    if type(proposal) is not ActionProposal:
        raise ValueError("Invalid action proposal")

    validated = ActionProposal.model_validate(
        proposal.model_dump(),
        strict=True,
    )

    data = validated.model_dump()
    data["created_at"] = validated.created_at.astimezone(timezone.utc)
    data["expires_at"] = validated.expires_at.astimezone(timezone.utc)

    normalized = ActionProposal.model_validate(data, strict=True)
    validate_proposal_policy(normalized)

    return normalized


def save_action_proposal(
    proposal: ActionProposal,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    """Persist a validated proposal and its initial audit event."""
    proposal = _validate_proposal(proposal)
    initialize_action_repository(db_path)

    with closing(_connect(db_path)) as connection:
        with write_transaction(connection, immediate=True):
            validate_proposal_policy(proposal)

            existing = connection.execute(
                """
                SELECT proposal_id FROM action_proposals
                WHERE incident_id = ? AND action_type = ?
                """,
                (proposal.incident_id, proposal.action_type.value),
            ).fetchone()

            if existing is not None:
                raise ValueError("Duplicate action proposal")

            fence_sqlite_write(connection)
            connection.execute(
                """
                INSERT INTO action_proposals (
                    proposal_id, incident_id, action_type,
                    reason, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(proposal.proposal_id),
                    proposal.incident_id,
                    proposal.action_type.value,
                    proposal.reason,
                    proposal.created_at.isoformat(),
                    proposal.expires_at.isoformat(),
                ),
            )

            fence_sqlite_write(connection)
            connection.execute(
                """
                INSERT INTO action_audit (
                    proposal_id, event_type, previous_status,
                    new_status, actor_id, details, occurred_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(proposal.proposal_id),
                    "proposal_created",
                    None,
                    "pending",
                    "system",
                    "Action proposal registered",
                    datetime.now(timezone.utc).isoformat(),
                ),
            )




    record_action_event(
        AuditEventType.ACTION_PROPOSED,
        proposal.proposal_id,
    )


def get_action_proposal(
    proposal_id: UUID,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict | None:
    """Retrieve a persisted action proposal."""
    if type(proposal_id) is not UUID:
        raise ValueError("Invalid proposal ID")

    db_path = Path(db_path)

    if not db_path.is_file():
        return None

    with closing(_connect(db_path)) as connection:
        row = connection.execute(
            """
            SELECT proposal_id, incident_id, action_type,
                   reason, created_at, expires_at, status
            FROM action_proposals
            WHERE proposal_id = ?
            """,
            (str(proposal_id),),
        ).fetchone()

    return dict(row) if row is not None else None




def _validate_human_approval(
    approval: HumanApproval,
) -> HumanApproval:
    """Revalidate and normalize a human decision."""
    if type(approval) is not HumanApproval:
        raise ValueError("Invalid human approval")

    validated = HumanApproval.model_validate(
        approval.model_dump(),
        strict=True,
    )

    data = validated.model_dump()
    data["decided_at"] = validated.decided_at.astimezone(timezone.utc)

    return HumanApproval.model_validate(data, strict=True)


def _restore_proposal(record: dict) -> ActionProposal:
    """Reconstruct a typed proposal from persistent storage."""

    return ActionProposal.model_validate(
        {
            "proposal_id": UUID(record["proposal_id"]),
            "incident_id": record["incident_id"],
            "action_type": ActionType(record["action_type"]),
            "reason": record["reason"],
            "created_at": datetime.fromisoformat(record["created_at"]),
            "expires_at": datetime.fromisoformat(record["expires_at"]),
        },
        strict=True,
    )


def _validate_decision(
    proposal: ActionProposal,
    approval: HumanApproval,
) -> None:
    """Validate a human decision against a stored proposal."""
    validate_proposal_policy(proposal)

    if approval.proposal_id != proposal.proposal_id:
        raise ValueError("Approval proposal mismatch")

    now = datetime.now(timezone.utc)

    if not proposal.created_at <= approval.decided_at <= now:
        raise ValueError("Invalid approval timestamp")

    if now >= proposal.expires_at:
        raise ValueError("Proposal has expired")


def _load_pending_proposal(
    connection: sqlite3.Connection,
    proposal_id: UUID,
) -> ActionProposal:
    """Load a pending proposal within a write transaction."""
    if not connection.in_transaction:
        raise RuntimeError("Active transaction required")

    row = connection.execute(
        """
        SELECT * FROM action_proposals
        WHERE proposal_id = ?
        """,
        (str(proposal_id),),
    ).fetchone()

    if row is None:
        raise ValueError("Proposal does not exist")

    if row["status"] != "pending":
        raise ValueError("Proposal is not pending")

    return _validate_proposal(_restore_proposal(dict(row)))


def save_human_approval(
    expected_proposal: ActionProposal,
    approval: HumanApproval,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    """Persist a human decision in an atomic transaction."""
    approval = _validate_human_approval(approval)

    with closing(_connect(db_path)) as connection:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            proposal = _load_pending_proposal(
                connection, approval.proposal_id,
            )
            expected = _validate_proposal(expected_proposal)

            if proposal != expected:
                raise ValueError("Proposal content mismatch")

            _validate_decision(proposal, approval)

            new_status = (
                "approved"
                if approval.decision.value == "approve"
                else "rejected"
            )

            connection.execute(
                """
                INSERT INTO human_approvals (
                    proposal_id, decision,
                    operator_id, decided_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    str(approval.proposal_id),
                    approval.decision.value,
                    approval.operator_id,
                    approval.decided_at.isoformat(),
                ),
            )

            cursor = connection.execute(
                """
                UPDATE action_proposals
                SET status = ?
                WHERE proposal_id = ? AND status = 'pending'
                """,
                (new_status, str(approval.proposal_id)),
            )

            if cursor.rowcount != 1:
                raise RuntimeError("Invalid proposal transition")

            connection.execute(
                """
                INSERT INTO action_audit (
                    proposal_id, event_type, previous_status,
                    new_status, actor_id, details, occurred_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(approval.proposal_id),
                    "human_decision_recorded",
                    "pending",
                    new_status,
                    approval.operator_id,
                    "Human decision registered",
                    datetime.now(timezone.utc).isoformat(),
                ),
            )


    record_action_event(
        (
            AuditEventType.ACTION_APPROVED
            if new_status == "approved"
            else AuditEventType.ACTION_REJECTED
        ),
        approval.proposal_id,
    )


def get_human_approval(
    proposal_id: UUID,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict | None:
    """Retrieve a persisted human decision."""
    if type(proposal_id) is not UUID:
        raise ValueError("Invalid proposal ID")

    db_path = Path(db_path)

    if not db_path.is_file():
        return None

    with closing(_connect(db_path)) as connection:
        row = connection.execute(
            """
            SELECT proposal_id, decision,
                   operator_id, decided_at
            FROM human_approvals
            WHERE proposal_id = ?
            """,
            (str(proposal_id),),
        ).fetchone()

    return dict(row) if row is not None else None


def _install_proposal_guard(
    connection: sqlite3.Connection,
) -> None:
    """Prevent modification of registered proposal content."""
    connection.execute(
        """
        CREATE TRIGGER IF NOT EXISTS protect_proposal_content
        BEFORE UPDATE OF proposal_id, incident_id,
            action_type, reason, created_at, expires_at
        ON action_proposals
        BEGIN
            SELECT RAISE(ABORT, 'Proposal content is immutable');
        END
        """
    )


def get_action_audit(
    proposal_id: UUID,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict]:
    """Retrieve the audit history of an action proposal."""
    if type(proposal_id) is not UUID:
        raise ValueError("Invalid proposal ID")

    if not Path(db_path).is_file():
        return []

    with closing(_connect(db_path)) as connection:
        rows = connection.execute(
            """
            SELECT * FROM action_audit
            WHERE proposal_id = ?
            ORDER BY id ASC
            """,
            (str(proposal_id),),
        ).fetchall()

    return [dict(row) for row in rows]


def _install_audit_guards(
    connection: sqlite3.Connection,
) -> None:
    """Protect audit records against updates and deletions."""
    for operation in ("UPDATE", "DELETE"):
        connection.execute(
            f"""
            CREATE TRIGGER IF NOT EXISTS
                protect_audit_{operation.lower()}
            BEFORE {operation} ON action_audit
            BEGIN
                SELECT RAISE(ABORT, 'Audit records are immutable');
            END
            """
        )
