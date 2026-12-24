"""The initial schema.

Revision ID: 0001
Revises:
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Apply this revision."""
    op.execute(sa.schema.CreateSequence(sa.Sequence("blobs_complete_seq")))
    op.create_table(
        "invites",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("code_hash", sa.LargeBinary(), nullable=False),
        sa.Column("quota_bytes", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note", sa.String(), nullable=True),
        sa.Column("created_by", sa.String(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code_hash"),
    )
    op.create_table(
        "seen_nonces",
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column(
            "seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.PrimaryKeyConstraint("kind", "nonce"),
    )
    op.create_table(
        "sign_ins",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("handle", sa.String(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("device_name", sa.String(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("kind", "handle"),
    )
    op.create_index(op.f("ix_sign_ins_subject"), "sign_ins", ["subject"], unique=False)
    op.create_table(
        "tenants",
        sa.Column("pk", sa.Uuid(), nullable=False),
        sa.Column("owner_anchor", sa.LargeBinary(), nullable=False),
        sa.Column("tenant_id", sa.LargeBinary(), nullable=False),
        sa.Column("owner_ed25519", sa.LargeBinary(), nullable=False),
        sa.Column("owner_slh_sha2", sa.LargeBinary(), nullable=False),
        sa.Column("owner_slh_shake", sa.LargeBinary(), nullable=False),
        sa.Column("quota_bytes", sa.BigInteger(), nullable=False),
        sa.Column("used_bytes", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("pk"),
        sa.UniqueConstraint("owner_anchor"),
    )
    op.create_table(
        "blobs",
        sa.Column("tenant_pk", sa.Uuid(), nullable=False),
        sa.Column("blob_id", sa.LargeBinary(), nullable=False),
        sa.Column("device", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("complete_seq", sa.BigInteger(), nullable=True),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("chunk_count", sa.Integer(), nullable=True),
        sa.Column("ciphertext_hash", sa.LargeBinary(), nullable=True),
        sa.ForeignKeyConstraint(["tenant_pk"], ["tenants.pk"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_pk", "blob_id"),
        sa.UniqueConstraint("complete_seq"),
    )
    op.create_table(
        "members",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_pk", sa.Uuid(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("role", sa.String(), nullable=False),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(["tenant_pk"], ["tenants.pk"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_pk", "subject"),
    )
    op.create_index(op.f("ix_members_subject"), "members", ["subject"], unique=False)
    op.create_index(op.f("ix_members_tenant_pk"), "members", ["tenant_pk"], unique=False)
    op.create_table(
        "records",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("tenant_pk", sa.Uuid(), nullable=False),
        sa.Column("device", sa.LargeBinary(), nullable=False),
        sa.Column("gen", sa.BigInteger(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Integer(), nullable=False),
        sa.Column("header", sa.LargeBinary(), nullable=False),
        sa.Column("body_hash", sa.LargeBinary(), nullable=False),
        sa.Column("rh", sa.LargeBinary(), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=True),
        sa.Column(
            "stored_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(["tenant_pk"], ["tenants.pk"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_pk", "device", "gen", "epoch", "seq"),
    )
    op.create_index(op.f("ix_records_tenant_pk"), "records", ["tenant_pk"], unique=False)
    op.create_index("ix_records_tenant_pk_id", "records", ["tenant_pk", "id"], unique=False)
    op.create_table(
        "statements",
        sa.Column("tenant_pk", sa.Uuid(), nullable=False),
        sa.Column("statement_class", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("body_hash", sa.LargeBinary(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column(
            "stored_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(["tenant_pk"], ["tenants.pk"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_pk", "statement_class", "name", "version"),
    )
    op.create_table(
        "streams",
        sa.Column("tenant_pk", sa.Uuid(), nullable=False),
        sa.Column("device", sa.LargeBinary(), nullable=False),
        sa.Column("gen", sa.BigInteger(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("next_seq", sa.Integer(), nullable=False),
        sa.Column("final", sa.Boolean(), nullable=False),
        sa.Column("t", sa.LargeBinary(), nullable=False),
        sa.Column("u_prev", sa.LargeBinary(), nullable=False),
        sa.Column("last_rh", sa.LargeBinary(), nullable=False),
        sa.Column("stored_bytes", sa.BigInteger(), nullable=False),
        sa.Column("newest_mark_id", sa.BigInteger(), nullable=True),
        sa.Column("newest_seal_id", sa.BigInteger(), nullable=True),
        sa.ForeignKeyConstraint(["tenant_pk"], ["tenants.pk"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_pk", "device"),
    )
    op.create_table(
        "blob_chunks",
        sa.Column("tenant_pk", sa.Uuid(), nullable=False),
        sa.Column("blob_id", sa.LargeBinary(), nullable=False),
        sa.Column("index", sa.Integer(), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("chunk_hash", sa.LargeBinary(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_pk", "blob_id"], ["blobs.tenant_pk", "blobs.blob_id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("tenant_pk", "blob_id", "index"),
    )


def downgrade() -> None:
    """Revert this revision."""
    op.drop_table("blob_chunks")
    op.drop_table("streams")
    op.drop_table("statements")
    op.drop_index("ix_records_tenant_pk_id", table_name="records")
    op.drop_index(op.f("ix_records_tenant_pk"), table_name="records")
    op.drop_table("records")
    op.drop_index(op.f("ix_members_tenant_pk"), table_name="members")
    op.drop_index(op.f("ix_members_subject"), table_name="members")
    op.drop_table("members")
    op.drop_table("blobs")
    op.drop_table("tenants")
    op.drop_index(op.f("ix_sign_ins_subject"), table_name="sign_ins")
    op.drop_table("sign_ins")
    op.drop_table("seen_nonces")
    op.drop_table("invites")
    op.execute(sa.schema.DropSequence(sa.Sequence("blobs_complete_seq")))
