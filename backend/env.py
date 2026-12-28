from alembic import context
from store import engine

with engine.begin() as conn:
    context.configure(connection=conn)
    context.run_migrations()
