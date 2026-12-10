from app.config import Settings


def test_empty_database_url_falls_back_to_sqlite():
    assert Settings(database_url="").database_url.startswith("sqlite:///")


def test_postgres_urls_use_psycopg_driver():
    neon = "postgresql://u:p@ep-x.neon.tech/db?sslmode=require"
    assert Settings(database_url=neon).database_url == "postgresql+psycopg://u:p@ep-x.neon.tech/db?sslmode=require"
    assert Settings(database_url="postgres://u:p@h/db").database_url == "postgresql+psycopg://u:p@h/db"
