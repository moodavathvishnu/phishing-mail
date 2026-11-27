import os
import sqlite3
import datetime
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.config import settings
from backend.database.models import Base, ThreatIntelligenceEntry, EmailItem, User, OAuthToken
from backend.threat_intel_rag.knowledge_base import THREAT_INTEL_RECORDS

from sqlalchemy import event

engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False, "timeout": 30} if "sqlite" in settings.DATABASE_URL else {},
    pool_pre_ping=True
)

@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    if "sqlite" in settings.DATABASE_URL:
        try:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=10000")
            cursor.close()
        except Exception:
            pass

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    """Initializes SQLite database tables and seeds Threat Intelligence records."""
    Base.metadata.create_all(bind=engine)
    
    # Auto-migrate columns if needed in existing SQLite table
    try:
        raw_conn = sqlite3.connect(settings.DATABASE_URL.replace("sqlite:///", ""))
        cursor = raw_conn.cursor()
        cursor.execute("PRAGMA table_info(email_items)")
        columns = [row[1] for row in cursor.fetchall()]
        if "user_id" not in columns:
            cursor.execute("ALTER TABLE email_items ADD COLUMN user_id VARCHAR(100)")
        if "is_quarantined" not in columns:
            cursor.execute("ALTER TABLE email_items ADD COLUMN is_quarantined BOOLEAN DEFAULT 0")
        if "is_sender_blocked" not in columns:
            cursor.execute("ALTER TABLE email_items ADD COLUMN is_sender_blocked BOOLEAN DEFAULT 0")
        if "is_defanged" not in columns:
            cursor.execute("ALTER TABLE email_items ADD COLUMN is_defanged BOOLEAN DEFAULT 0")
        if "action_log" not in columns:
            cursor.execute("ALTER TABLE email_items ADD COLUMN action_log JSON DEFAULT '[]'")
        raw_conn.commit()
        raw_conn.close()
    except Exception as e:
        print(f"[!] Migration notice: {e}")

    db = SessionLocal()
    try:
        # Seed Threat Intel Knowledge Base
        if db.query(ThreatIntelligenceEntry).count() == 0:
            for rec in THREAT_INTEL_RECORDS:
                entry = ThreatIntelligenceEntry(
                    id=rec["id"],
                    title=rec["title"],
                    mitre_id=rec["mitre_id"],
                    tactic=rec["tactic"],
                    severity=rec["severity"],
                    description=rec["description"],
                    keywords_json=rec["keywords"],
                    playbook=rec["recommended_playbook"]
                )
                db.add(entry)
            db.commit()
    except Exception as e:
        db.rollback()
        print(f"[!] Database init error: {e}")
    finally:
        db.close()
