"""Read helpers shared by rules, pages and reports."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from vektore.storage.models import EntityType, Fact


def current_facts(session: Session, entity_type: EntityType, entity_id: int) -> dict[str, Fact]:
    """The newest observation of each fact key on one entity."""
    rows = session.scalars(
        select(Fact)
        .where(Fact.entity_type == entity_type, Fact.entity_id == entity_id)
        .order_by(Fact.observed_at, Fact.id)
    )
    return {fact.key: fact for fact in rows}
