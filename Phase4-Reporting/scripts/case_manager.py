#!/usr/bin/env python3
"""
Case Manager - Phase 4: Forensic Reporting
Manages forensic cases, evidence inventory, and case workflows

Features:
- Multi-case management
- Evidence inventory tracking
- Task assignment and workflow
- Case notes and documentation
- SQLite database backend
- REST API compatible

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import sqlite3
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional

class CaseManager:
    """Manage forensic investigation cases"""

    def __init__(self, database_path: str = "cases.db"):
        """
        Initialize case manager

        Args:
            database_path: Path to SQLite database
        """
        self.db_path = Path(database_path)
        self.init_database()

    def init_database(self):
        """Initialize SQLite database with schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Cases table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                case_number TEXT UNIQUE NOT NULL,
                case_name TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL,
                priority TEXT,
                created_date TEXT NOT NULL,
                closed_date TEXT,
                examiner TEXT,
                notes TEXT,
                metadata TEXT
            )
        """)

        # Evidence table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                evidence_number TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_size INTEGER,
                file_type TEXT,
                md5_hash TEXT,
                sha1_hash TEXT,
                sha256_hash TEXT,
                collected_date TEXT NOT NULL,
                collected_by TEXT,
                description TEXT,
                status TEXT NOT NULL,
                metadata TEXT,
                FOREIGN KEY (case_id) REFERENCES cases(case_id)
            )
        """)

        # Tasks table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                task_name TEXT NOT NULL,
                description TEXT,
                assigned_to TEXT,
                status TEXT NOT NULL,
                priority TEXT,
                created_date TEXT NOT NULL,
                due_date TEXT,
                completed_date TEXT,
                notes TEXT,
                FOREIGN KEY (case_id) REFERENCES cases(case_id)
            )
        """)

        # Case notes table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS case_notes (
                note_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                note_text TEXT NOT NULL,
                created_date TEXT NOT NULL,
                created_by TEXT,
                note_type TEXT,
                FOREIGN KEY (case_id) REFERENCES cases(case_id)
            )
        """)

        conn.commit()
        conn.close()

    def create_case(self, case_number: str, case_name: str, description: str = "",
                    examiner: str = "", priority: str = "MEDIUM") -> str:
        """
        Create a new forensic case

        Args:
            case_number: Unique case number
            case_name: Case name/title
            description: Case description
            examiner: Lead examiner name
            priority: Case priority (LOW, MEDIUM, HIGH, CRITICAL)

        Returns:
            Case ID (UUID)
        """
        case_id = str(uuid.uuid4())
        created_date = datetime.utcnow().isoformat() + 'Z'

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute("""
                INSERT INTO cases (case_id, case_number, case_name, description, status,
                                 priority, created_date, examiner, notes, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (case_id, case_number, case_name, description, 'OPEN',
                  priority, created_date, examiner, '', '{}'))

            conn.commit()
            print(f"[+] Case created: {case_number} (ID: {case_id})")
            return case_id

        except sqlite3.IntegrityError:
            print(f"[!] Case number already exists: {case_number}")
            return None
        finally:
            conn.close()

    def add_evidence(self, case_id: str, file_path: str, evidence_number: str,
                     collected_by: str = "", description: str = "",
                     hashes: Dict[str, str] = None) -> str:
        """
        Add evidence to a case

        Args:
            case_id: Case ID
            file_path: Path to evidence file
            evidence_number: Unique evidence number
            collected_by: Collector name
            description: Evidence description
            hashes: Dictionary of hash values (md5, sha1, sha256)

        Returns:
            Evidence ID (UUID)
        """
        evidence_id = str(uuid.uuid4())
        collected_date = datetime.utcnow().isoformat() + 'Z'

        path = Path(file_path)
        file_name = path.name
        file_size = path.stat().st_size if path.exists() else 0

        hashes = hashes or {}

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO evidence (evidence_id, case_id, evidence_number, file_path,
                                file_name, file_size, file_type, md5_hash, sha1_hash,
                                sha256_hash, collected_date, collected_by, description,
                                status, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (evidence_id, case_id, evidence_number, str(file_path), file_name,
              file_size, '', hashes.get('md5', ''), hashes.get('sha1', ''),
              hashes.get('sha256', ''), collected_date, collected_by, description,
              'COLLECTED', '{}'))

        conn.commit()
        conn.close()

        print(f"[+] Evidence added: {evidence_number} (ID: {evidence_id})")
        return evidence_id

    def add_task(self, case_id: str, task_name: str, description: str = "",
                 assigned_to: str = "", priority: str = "MEDIUM",
                 due_date: str = None) -> str:
        """
        Add task to a case

        Args:
            case_id: Case ID
            task_name: Task name
            description: Task description
            assigned_to: Assignee name
            priority: Task priority
            due_date: Due date (ISO format)

        Returns:
            Task ID (UUID)
        """
        task_id = str(uuid.uuid4())
        created_date = datetime.utcnow().isoformat() + 'Z'

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO tasks (task_id, case_id, task_name, description, assigned_to,
                             status, priority, created_date, due_date, completed_date, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (task_id, case_id, task_name, description, assigned_to, 'PENDING',
              priority, created_date, due_date, None, ''))

        conn.commit()
        conn.close()

        print(f"[+] Task added: {task_name} (ID: {task_id})")
        return task_id

    def add_note(self, case_id: str, note_text: str, created_by: str = "",
                 note_type: str = "GENERAL") -> str:
        """
        Add note to a case

        Args:
            case_id: Case ID
            note_text: Note content
            created_by: Note author
            note_type: Note type (GENERAL, ANALYSIS, FINDING, etc.)

        Returns:
            Note ID (UUID)
        """
        note_id = str(uuid.uuid4())
        created_date = datetime.utcnow().isoformat() + 'Z'

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO case_notes (note_id, case_id, note_text, created_date,
                                  created_by, note_type)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (note_id, case_id, note_text, created_date, created_by, note_type))

        conn.commit()
        conn.close()

        print(f"[+] Note added to case (ID: {note_id})")
        return note_id

    def get_case(self, case_id: str) -> Optional[Dict]:
        """Get case details"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,))
        row = cursor.fetchone()

        conn.close()

        if row:
            return dict(row)
        return None

    def get_case_evidence(self, case_id: str) -> List[Dict]:
        """Get all evidence for a case"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY collected_date",
                      (case_id,))
        rows = cursor.fetchall()

        conn.close()

        return [dict(row) for row in rows]

    def get_case_tasks(self, case_id: str) -> List[Dict]:
        """Get all tasks for a case"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM tasks WHERE case_id = ? ORDER BY created_date",
                      (case_id,))
        rows = cursor.fetchall()

        conn.close()

        return [dict(row) for row in rows]

    def get_case_notes(self, case_id: str) -> List[Dict]:
        """Get all notes for a case"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_date",
                      (case_id,))
        rows = cursor.fetchall()

        conn.close()

        return [dict(row) for row in rows]

    def update_case_status(self, case_id: str, status: str):
        """Update case status (OPEN, IN_PROGRESS, CLOSED, ARCHIVED)"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        if status == 'CLOSED':
            closed_date = datetime.utcnow().isoformat() + 'Z'
            cursor.execute("UPDATE cases SET status = ?, closed_date = ? WHERE case_id = ?",
                         (status, closed_date, case_id))
        else:
            cursor.execute("UPDATE cases SET status = ? WHERE case_id = ?",
                         (status, case_id))

        conn.commit()
        conn.close()

        print(f"[+] Case status updated: {status}")

    def update_task_status(self, task_id: str, status: str):
        """Update task status (PENDING, IN_PROGRESS, COMPLETED, CANCELLED)"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        if status == 'COMPLETED':
            completed_date = datetime.utcnow().isoformat() + 'Z'
            cursor.execute("UPDATE tasks SET status = ?, completed_date = ? WHERE task_id = ?",
                         (status, completed_date, task_id))
        else:
            cursor.execute("UPDATE tasks SET status = ? WHERE task_id = ?",
                         (status, task_id))

        conn.commit()
        conn.close()

        print(f"[+] Task status updated: {status}")

    def export_case_summary(self, case_id: str, output_file: str):
        """Export case summary to JSON"""
        case = self.get_case(case_id)
        if not case:
            print(f"[!] Case not found: {case_id}")
            return

        evidence = self.get_case_evidence(case_id)
        tasks = self.get_case_tasks(case_id)
        notes = self.get_case_notes(case_id)

        summary = {
            'case': case,
            'evidence': evidence,
            'tasks': tasks,
            'notes': notes,
            'export_date': datetime.utcnow().isoformat() + 'Z'
        }

        with open(output_file, 'w') as f:
            json.dump(summary, f, indent=2)

        print(f"[+] Case summary exported: {output_file}")

    def list_cases(self, status: str = None) -> List[Dict]:
        """List all cases, optionally filtered by status"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        if status:
            cursor.execute("SELECT * FROM cases WHERE status = ? ORDER BY created_date DESC",
                         (status,))
        else:
            cursor.execute("SELECT * FROM cases ORDER BY created_date DESC")

        rows = cursor.fetchall()
        conn.close()

        return [dict(row) for row in rows]

    def print_case_summary(self, case_id: str):
        """Print case summary to console"""
        case = self.get_case(case_id)
        if not case:
            print(f"[!] Case not found: {case_id}")
            return

        evidence = self.get_case_evidence(case_id)
        tasks = self.get_case_tasks(case_id)

        print("\n" + "="*60)
        print("CASE SUMMARY")
        print("="*60)
        print(f"Case Number: {case['case_number']}")
        print(f"Case Name: {case['case_name']}")
        print(f"Status: {case['status']}")
        print(f"Priority: {case['priority']}")
        print(f"Examiner: {case['examiner']}")
        print(f"Created: {case['created_date']}")
        if case['closed_date']:
            print(f"Closed: {case['closed_date']}")
        print(f"\nDescription: {case['description']}")
        print(f"\nEvidence Items: {len(evidence)}")
        print(f"Tasks: {len(tasks)} ({sum(1 for t in tasks if t['status'] == 'COMPLETED')} completed)")
        print("="*60 + "\n")


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Forensic Case Management System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create a new case
  python case_manager.py --create --case-number "2024-001" --case-name "Ransomware Incident" --examiner "John Doe"

  # Add evidence to case
  python case_manager.py --add-evidence --case-id "abc123" --file "malware.exe" --evidence-number "E001"

  # List all open cases
  python case_manager.py --list --status OPEN

  # Export case summary
  python case_manager.py --export --case-id "abc123" --output case_summary.json
        """
    )

    parser.add_argument('--database', default='cases.db', help='Database file path')
    parser.add_argument('--create', action='store_true', help='Create new case')
    parser.add_argument('--case-number', help='Case number')
    parser.add_argument('--case-name', help='Case name')
    parser.add_argument('--description', help='Case description')
    parser.add_argument('--examiner', help='Lead examiner')
    parser.add_argument('--priority', choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                       default='MEDIUM', help='Case priority')
    parser.add_argument('--add-evidence', action='store_true', help='Add evidence')
    parser.add_argument('--case-id', help='Case ID')
    parser.add_argument('--file', help='Evidence file path')
    parser.add_argument('--evidence-number', help='Evidence number')
    parser.add_argument('--list', action='store_true', help='List cases')
    parser.add_argument('--status', help='Filter by status')
    parser.add_argument('--export', action='store_true', help='Export case summary')
    parser.add_argument('--output', help='Output file')
    parser.add_argument('--summary', action='store_true', help='Print case summary')

    args = parser.parse_args()

    # Create case manager
    manager = CaseManager(args.database)

    if args.create:
        if not args.case_number or not args.case_name:
            print("[!] --case-number and --case-name required")
            return

        case_id = manager.create_case(
            args.case_number,
            args.case_name,
            args.description or '',
            args.examiner or '',
            args.priority
        )

        if case_id:
            print(f"\n[+] Case created successfully")
            print(f"[+] Case ID: {case_id}")
            print(f"\n[*] Use this Case ID for all subsequent operations")

    elif args.add_evidence:
        if not args.case_id or not args.file or not args.evidence_number:
            print("[!] --case-id, --file, and --evidence-number required")
            return

        manager.add_evidence(args.case_id, args.file, args.evidence_number)

    elif args.list:
        cases = manager.list_cases(args.status)
        print(f"\n[*] Found {len(cases)} case(s)")
        for case in cases:
            print(f"\n{case['case_number']}: {case['case_name']}")
            print(f"  ID: {case['case_id']}")
            print(f"  Status: {case['status']} | Priority: {case['priority']}")
            print(f"  Created: {case['created_date']}")

    elif args.export:
        if not args.case_id or not args.output:
            print("[!] --case-id and --output required")
            return

        manager.export_case_summary(args.case_id, args.output)

    elif args.summary:
        if not args.case_id:
            print("[!] --case-id required")
            return

        manager.print_case_summary(args.case_id)

    else:
        parser.print_help()


if __name__ == '__main__':
    main()
