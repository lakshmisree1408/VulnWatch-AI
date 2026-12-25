from alembic import context

from app.core.config import Settings
from app.db.models import Base
from app.db.session import build_engine

settings = Settings()
if settings.database_url is None:
    raise RuntimeError("Set DATABASE_URL in backend/.env before running migrations.")
url = settings.database_url.get_secret_value()

if context.is_offline_mode():
    context.configure(
        url=url,
        target_metadata=Base.metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()
else:

    def run(connection):
        context.configure(
            connection=connection, target_metadata=Base.metadata, compare_type=True
        )
        with context.begin_transaction():
            context.run_migrations()

    supplied = context.config.attributes.get("connection")
    if supplied is not None:
        run(supplied)
    else:
        engine = build_engine(url)
        with engine.connect() as connection:
            run(connection)
        engine.dispose()
