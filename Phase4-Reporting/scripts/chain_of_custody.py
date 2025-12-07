#!/usr/bin/env python3
"""
Chain of Custody - Phase 4: Forensic Reporting
Tamper-proof blockchain-based chain of custody tracking

Features:
- Blockchain-based immutable audit trail
- SHA-256 hash verification
- Evidence state management
- Check-in/check-out tracking
- Cryptographic integrity verification

Based on: Blockchain-Chain-of-Custody concept from PDF

Author: ZIWIZ Forensic Pipeline
License: MIT
"""

import hashlib
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional

class ChainOfCustodyBlock:
    """Single block in chain of custody"""

    def __init__(self, index: int, timestamp: str, data: Dict,
                 previous_hash: str):
        """
        Initialize chain block

        Args:
            index: Block index
            timestamp: ISO timestamp
            data: Block data (action, evidence, etc.)
            previous_hash: Hash of previous block
        """
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self) -> str:
        """Calculate SHA-256 hash of block"""
        block_string = json.dumps({
            'index': self.index,
            'timestamp': self.timestamp,
            'data': self.data,
            'previous_hash': self.previous_hash,
        }, sort_keys=True)

        return hashlib.sha256(block_string.encode()).hexdigest()

    def to_dict(self) -> Dict:
        """Convert block to dictionary"""
        return {
            'index': self.index,
            'timestamp': self.timestamp,
            'data': self.data,
            'previous_hash': self.previous_hash,
            'hash': self.hash,
        }


class ChainOfCustody:
    """Blockchain-based chain of custody manager"""

    # Evidence states
    STATE_INITIAL = 'INITIAL'
    STATE_COLLECTED = 'COLLECTED'
    STATE_CHECKEDIN = 'CHECKEDIN'
    STATE_CHECKEDOUT = 'CHECKEDOUT'
    STATE_ANALYZED = 'ANALYZED'
    STATE_STORED = 'STORED'
    STATE_DISPOSED = 'DISPOSED'
    STATE_DESTROYED = 'DESTROYED'
    STATE_RELEASED = 'RELEASED'

    def __init__(self, case_id: str = None):
        """
        Initialize chain of custody

        Args:
            case_id: Associated case ID
        """
        self.case_id = case_id or str(uuid.uuid4())
        self.chain = []
        self.evidence_registry = {}  # evidence_id -> current state
        self.create_genesis_block()

    def create_genesis_block(self):
        """Create the first block in the chain"""
        genesis_data = {
            'action': 'GENESIS',
            'case_id': self.case_id,
            'description': 'Chain of custody initialized',
            'created_by': 'SYSTEM',
        }

        genesis_block = ChainOfCustodyBlock(
            index=0,
            timestamp=datetime.utcnow().isoformat() + 'Z',
            data=genesis_data,
            previous_hash='0'
        )

        self.chain.append(genesis_block)

    def add_evidence(self, evidence_id: str, evidence_number: str,
                     description: str, collected_by: str, location: str = "",
                     file_hash: str = "") -> bool:
        """
        Add new evidence to chain of custody

        Args:
            evidence_id: Unique evidence ID
            evidence_number: Evidence number
            description: Evidence description
            collected_by: Collector name
            location: Collection location
            file_hash: SHA-256 hash of evidence file

        Returns:
            True if successful
        """
        if evidence_id in self.evidence_registry:
            print(f"[!] Evidence already exists: {evidence_id}")
            return False

        data = {
            'action': 'ADD_EVIDENCE',
            'evidence_id': evidence_id,
            'evidence_number': evidence_number,
            'description': description,
            'state': self.STATE_INITIAL,
            'collected_by': collected_by,
            'location': location,
            'file_hash': file_hash,
        }

        self._add_block(data)

        self.evidence_registry[evidence_id] = {
            'evidence_number': evidence_number,
            'current_state': self.STATE_INITIAL,
            'last_action': 'ADD_EVIDENCE',
            'last_updated': data['timestamp'] if 'timestamp' in data else datetime.utcnow().isoformat() + 'Z',
        }

        print(f"[+] Evidence added to chain: {evidence_number}")
        return True

    def check_in(self, evidence_id: str, checked_in_by: str,
                 location: str = "", notes: str = "") -> bool:
        """
        Check in evidence

        Args:
            evidence_id: Evidence ID
            checked_in_by: Person checking in
            location: Storage location
            notes: Additional notes

        Returns:
            True if successful
        """
        if evidence_id not in self.evidence_registry:
            print(f"[!] Evidence not found: {evidence_id}")
            return False

        data = {
            'action': 'CHECKIN',
            'evidence_id': evidence_id,
            'state': self.STATE_CHECKEDIN,
            'checked_in_by': checked_in_by,
            'location': location,
            'notes': notes,
        }

        self._add_block(data)

        self.evidence_registry[evidence_id]['current_state'] = self.STATE_CHECKEDIN
        self.evidence_registry[evidence_id]['last_action'] = 'CHECKIN'

        print(f"[+] Evidence checked in: {evidence_id}")
        return True

    def check_out(self, evidence_id: str, checked_out_by: str,
                  purpose: str = "", notes: str = "") -> bool:
        """
        Check out evidence

        Args:
            evidence_id: Evidence ID
            checked_out_by: Person checking out
            purpose: Purpose of checkout
            notes: Additional notes

        Returns:
            True if successful
        """
        if evidence_id not in self.evidence_registry:
            print(f"[!] Evidence not found: {evidence_id}")
            return False

        data = {
            'action': 'CHECKOUT',
            'evidence_id': evidence_id,
            'state': self.STATE_CHECKEDOUT,
            'checked_out_by': checked_out_by,
            'purpose': purpose,
            'notes': notes,
        }

        self._add_block(data)

        self.evidence_registry[evidence_id]['current_state'] = self.STATE_CHECKEDOUT
        self.evidence_registry[evidence_id]['last_action'] = 'CHECKOUT'

        print(f"[+] Evidence checked out: {evidence_id}")
        return True

    def update_state(self, evidence_id: str, new_state: str, updated_by: str,
                     notes: str = "") -> bool:
        """
        Update evidence state

        Args:
            evidence_id: Evidence ID
            new_state: New state
            updated_by: Person making update
            notes: Notes about state change

        Returns:
            True if successful
        """
        if evidence_id not in self.evidence_registry:
            print(f"[!] Evidence not found: {evidence_id}")
            return False

        data = {
            'action': 'STATE_UPDATE',
            'evidence_id': evidence_id,
            'old_state': self.evidence_registry[evidence_id]['current_state'],
            'new_state': new_state,
            'updated_by': updated_by,
            'notes': notes,
        }

        self._add_block(data)

        self.evidence_registry[evidence_id]['current_state'] = new_state
        self.evidence_registry[evidence_id]['last_action'] = 'STATE_UPDATE'

        print(f"[+] Evidence state updated: {new_state}")
        return True

    def _add_block(self, data: Dict):
        """Add a new block to the chain"""
        previous_block = self.chain[-1]

        # Add timestamp if not present
        if 'timestamp' not in data:
            data['timestamp'] = datetime.utcnow().isoformat() + 'Z'

        new_block = ChainOfCustodyBlock(
            index=len(self.chain),
            timestamp=data['timestamp'],
            data=data,
            previous_hash=previous_block.hash
        )

        self.chain.append(new_block)

    def get_evidence_history(self, evidence_id: str) -> List[Dict]:
        """Get complete history for evidence"""
        history = []

        for block in self.chain:
            if block.data.get('evidence_id') == evidence_id:
                history.append(block.to_dict())

        return history

    def verify_chain(self) -> bool:
        """
        Verify integrity of entire chain

        Returns:
            True if chain is valid, False if tampered
        """
        print("[*] Verifying chain of custody integrity...")

        for i in range(1, len(self.chain)):
            current_block = self.chain[i]
            previous_block = self.chain[i - 1]

            # Verify current block hash
            if current_block.hash != current_block.calculate_hash():
                print(f"[!] Block {i} has been tampered with")
                return False

            # Verify chain linkage
            if current_block.previous_hash != previous_block.hash:
                print(f"[!] Chain broken at block {i}")
                return False

        print("[+] Chain integrity verified: PASS")
        return True

    def export_chain(self, output_file: str):
        """Export chain to JSON file"""
        chain_data = {
            'case_id': self.case_id,
            'total_blocks': len(self.chain),
            'evidence_count': len(self.evidence_registry),
            'export_date': datetime.utcnow().isoformat() + 'Z',
            'chain': [block.to_dict() for block in self.chain],
            'evidence_registry': self.evidence_registry,
        }

        with open(output_file, 'w') as f:
            json.dump(chain_data, f, indent=2)

        print(f"[+] Chain exported: {output_file}")

    def import_chain(self, input_file: str) -> bool:
        """Import chain from JSON file"""
        try:
            with open(input_file, 'r') as f:
                chain_data = json.load(f)

            self.case_id = chain_data['case_id']
            self.evidence_registry = chain_data['evidence_registry']

            # Reconstruct chain
            self.chain = []
            for block_data in chain_data['chain']:
                block = ChainOfCustodyBlock(
                    index=block_data['index'],
                    timestamp=block_data['timestamp'],
                    data=block_data['data'],
                    previous_hash=block_data['previous_hash']
                )

                # Verify hash matches
                if block.hash != block_data['hash']:
                    print(f"[!] Hash mismatch at block {block.index}")
                    return False

                self.chain.append(block)

            print(f"[+] Chain imported: {len(self.chain)} blocks")

            # Verify entire chain
            return self.verify_chain()

        except Exception as e:
            print(f"[!] Import failed: {e}")
            return False

    def generate_report(self, output_file: str):
        """Generate human-readable chain of custody report"""
        with open(output_file, 'w') as f:
            f.write("="*80 + "\n")
            f.write("CHAIN OF CUSTODY REPORT\n")
            f.write("="*80 + "\n\n")

            f.write(f"Case ID: {self.case_id}\n")
            f.write(f"Total Blocks: {len(self.chain)}\n")
            f.write(f"Evidence Items: {len(self.evidence_registry)}\n")
            f.write(f"Report Date: {datetime.utcnow().isoformat()}Z\n\n")

            # Chain integrity
            is_valid = self.verify_chain()
            f.write(f"Chain Integrity: {'VERIFIED' if is_valid else 'FAILED'}\n\n")

            # Evidence summary
            f.write("="*80 + "\n")
            f.write("EVIDENCE SUMMARY\n")
            f.write("="*80 + "\n\n")

            for evidence_id, info in self.evidence_registry.items():
                f.write(f"Evidence Number: {info['evidence_number']}\n")
                f.write(f"  ID: {evidence_id}\n")
                f.write(f"  Current State: {info['current_state']}\n")
                f.write(f"  Last Action: {info['last_action']}\n")
                f.write(f"  Last Updated: {info.get('last_updated', 'N/A')}\n\n")

            # Chronological chain
            f.write("="*80 + "\n")
            f.write("CHRONOLOGICAL CHAIN OF CUSTODY\n")
            f.write("="*80 + "\n\n")

            for block in self.chain:
                f.write(f"Block #{block.index}\n")
                f.write(f"Timestamp: {block.timestamp}\n")
                f.write(f"Action: {block.data.get('action', 'N/A')}\n")

                if 'evidence_id' in block.data:
                    f.write(f"Evidence ID: {block.data['evidence_id']}\n")

                if 'state' in block.data:
                    f.write(f"State: {block.data['state']}\n")

                for key, value in block.data.items():
                    if key not in ['action', 'evidence_id', 'state', 'timestamp']:
                        f.write(f"{key}: {value}\n")

                f.write(f"Block Hash: {block.hash}\n")
                f.write(f"Previous Hash: {block.previous_hash}\n")
                f.write("\n")

        print(f"[+] Report generated: {output_file}")

    def print_summary(self):
        """Print chain summary to console"""
        print("\n" + "="*60)
        print("CHAIN OF CUSTODY SUMMARY")
        print("="*60)
        print(f"Case ID: {self.case_id}")
        print(f"Total Blocks: {len(self.chain)}")
        print(f"Evidence Items: {len(self.evidence_registry)}")

        is_valid = self.verify_chain()
        print(f"Chain Integrity: {'VERIFIED ✓' if is_valid else 'FAILED ✗'}")

        print(f"\nEvidence Status:")
        states = {}
        for info in self.evidence_registry.values():
            state = info['current_state']
            states[state] = states.get(state, 0) + 1

        for state, count in states.items():
            print(f"  {state}: {count}")

        print("="*60 + "\n")


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Blockchain-based Chain of Custody Manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create new chain and add evidence
  python chain_of_custody.py --create --case-id "2024-001" --add-evidence \\
      --evidence-id "E001" --evidence-number "2024-001-E001" \\
      --description "Malware sample" --collected-by "John Doe"

  # Check out evidence
  python chain_of_custody.py --load chain.json --checkout --evidence-id "E001" \\
      --checked-out-by "Jane Smith" --purpose "Analysis"

  # Check in evidence
  python chain_of_custody.py --load chain.json --checkin --evidence-id "E001" \\
      --checked-in-by "Jane Smith" --location "Evidence Locker 5"

  # Verify chain integrity
  python chain_of_custody.py --load chain.json --verify

  # Generate report
  python chain_of_custody.py --load chain.json --report custody_report.txt
        """
    )

    parser.add_argument('--create', action='store_true', help='Create new chain')
    parser.add_argument('--load', help='Load existing chain from file')
    parser.add_argument('--case-id', help='Case ID')
    parser.add_argument('--add-evidence', action='store_true', help='Add evidence')
    parser.add_argument('--evidence-id', help='Evidence ID')
    parser.add_argument('--evidence-number', help='Evidence number')
    parser.add_argument('--description', help='Evidence description')
    parser.add_argument('--collected-by', help='Collector name')
    parser.add_argument('--file-hash', help='SHA-256 hash of evidence file')
    parser.add_argument('--checkin', action='store_true', help='Check in evidence')
    parser.add_argument('--checkout', action='store_true', help='Check out evidence')
    parser.add_argument('--checked-in-by', help='Person checking in')
    parser.add_argument('--checked-out-by', help='Person checking out')
    parser.add_argument('--location', help='Storage location')
    parser.add_argument('--purpose', help='Purpose of checkout')
    parser.add_argument('--notes', help='Additional notes')
    parser.add_argument('--verify', action='store_true', help='Verify chain integrity')
    parser.add_argument('--report', help='Generate report to file')
    parser.add_argument('--output', help='Save chain to file')
    parser.add_argument('--summary', action='store_true', help='Print summary')

    args = parser.parse_args()

    # Create or load chain
    if args.create:
        custody = ChainOfCustody(args.case_id)
        print(f"[+] Chain of custody created")
    elif args.load:
        custody = ChainOfCustody()
        if not custody.import_chain(args.load):
            print("[!] Failed to load chain")
            return
    else:
        parser.print_help()
        return

    # Perform actions
    if args.add_evidence:
        if not all([args.evidence_id, args.evidence_number, args.description, args.collected_by]):
            print("[!] Required: --evidence-id, --evidence-number, --description, --collected-by")
            return

        custody.add_evidence(
            args.evidence_id,
            args.evidence_number,
            args.description,
            args.collected_by,
            args.location or '',
            args.file_hash or ''
        )

    if args.checkin:
        if not all([args.evidence_id, args.checked_in_by]):
            print("[!] Required: --evidence-id, --checked-in-by")
            return

        custody.check_in(
            args.evidence_id,
            args.checked_in_by,
            args.location or '',
            args.notes or ''
        )

    if args.checkout:
        if not all([args.evidence_id, args.checked_out_by]):
            print("[!] Required: --evidence-id, --checked-out-by")
            return

        custody.check_out(
            args.evidence_id,
            args.checked_out_by,
            args.purpose or '',
            args.notes or ''
        )

    if args.verify:
        custody.verify_chain()

    if args.report:
        custody.generate_report(args.report)

    if args.summary:
        custody.print_summary()

    # Save chain
    if args.output:
        custody.export_chain(args.output)


if __name__ == '__main__':
    main()
