"""Initial schema: advisories, aliases, tags, organisation records.

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "advisories",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("modified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("saved_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "advisory_aliases",
        sa.Column("name", sa.String(128), primary_key=True),
        sa.Column(
            "advisory_id",
            sa.String(128),
            sa.ForeignKey("advisories.id", ondelete="CASCADE"),
            nullable=False,
        ),
    )
    op.create_index("ix_advisory_aliases_advisory_id", "advisory_aliases", ["advisory_id"])
    op.create_table(
        "advisory_tags",
        sa.Column(
            "advisory_id",
            sa.String(128),
            sa.ForeignKey("advisories.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("kind", sa.String(32), primary_key=True),
        sa.Column("value", sa.String(128), primary_key=True),
    )
    op.create_index("ix_advisory_tags_kind_value", "advisory_tags", ["kind", "value"])
    op.create_table(
        "organisation_records",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("schema_version", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("verified_on", sa.Date(), nullable=True),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("saved_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("organisation_records")
    op.drop_index("ix_advisory_tags_kind_value", table_name="advisory_tags")
    op.drop_table("advisory_tags")
    op.drop_index("ix_advisory_aliases_advisory_id", table_name="advisory_aliases")
    op.drop_table("advisory_aliases")
    op.drop_table("advisories")
