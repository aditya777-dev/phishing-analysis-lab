"""phase6_scoring_and_enrichment

Revision ID: b7e9f2a1c3d4
Revises: 3c46f6381059
Create Date: 2026-06-08 12:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = 'b7e9f2a1c3d4'
down_revision: Union[str, Sequence[str], None] = '3c46f6381059'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('submissions', sa.Column('score',   sa.Integer(), nullable=True))
    op.add_column('submissions', sa.Column('verdict', sa.String(16), nullable=True))
    op.add_column('url_analysis', sa.Column('abuseipdb_report', sa.JSON(), nullable=True))
    op.add_column('url_analysis', sa.Column('urlscan_verdict',  sa.String(32), nullable=True))


def downgrade() -> None:
    op.drop_column('url_analysis', 'urlscan_verdict')
    op.drop_column('url_analysis', 'abuseipdb_report')
    op.drop_column('submissions', 'verdict')
    op.drop_column('submissions', 'score')
