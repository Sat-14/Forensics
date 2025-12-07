#!/usr/bin/env python3
"""
ZIWIZ Detection Scoring Adjustment Utility
==========================================
Easily adjust detection scoring thresholds without editing code.

Usage:
    python adjust_scoring.py --list                    # Show current settings
    python adjust_scoring.py --preset balanced         # Use balanced preset (default)
    python adjust_scoring.py --preset sensitive        # Increase sensitivity (more detections)
    python adjust_scoring.py --preset strict           # Decrease sensitivity (fewer false positives)
    python adjust_scoring.py --threshold 35            # Set custom malware threshold
    python adjust_scoring.py --yara-points 50          # Adjust YARA points
    python adjust_scoring.py --backup                  # Backup current config
    python adjust_scoring.py --restore                 # Restore from backup
"""

import json
import argparse
import shutil
from pathlib import Path
from datetime import datetime


class ScoringAdjuster:
    def __init__(self):
        self.config_path = Path(__file__).parent / "detection_scoring_config.json"
        self.backup_dir = Path(__file__).parent / "scoring_backups"
        self.backup_dir.mkdir(exist_ok=True)
        self.config = self.load_config()

    def load_config(self):
        """Load current scoring configuration"""
        try:
            with open(self.config_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"❌ Configuration file not found: {self.config_path}")
            return None

    def save_config(self):
        """Save configuration to file"""
        with open(self.config_path, 'w') as f:
            json.dump(self.config, f, indent=2)
        print(f"✅ Configuration saved to {self.config_path}")

    def backup_config(self):
        """Create backup of current configuration"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = self.backup_dir / f"scoring_config_backup_{timestamp}.json"
        shutil.copy(self.config_path, backup_path)
        print(f"✅ Backup created: {backup_path}")
        return backup_path

    def restore_config(self):
        """Restore from latest backup"""
        backups = sorted(self.backup_dir.glob("scoring_config_backup_*.json"))
        if not backups:
            print("❌ No backups found")
            return False

        latest_backup = backups[-1]
        print(f"📥 Restoring from: {latest_backup}")
        shutil.copy(latest_backup, self.config_path)
        self.config = self.load_config()
        print("✅ Configuration restored")
        return True

    def show_current_settings(self):
        """Display current scoring settings"""
        if not self.config:
            return

        rules = self.config.get('scoring_rules', {})
        thresholds = self.config.get('detection_thresholds', {})

        print("\n" + "="*70)
        print("🎯 CURRENT DETECTION SCORING SETTINGS")
        print("="*70)

        # Malware threshold
        malware_threshold = thresholds.get('malware_threshold', {}).get('points', 40)
        print(f"\n📊 Malware Detection Threshold: {malware_threshold} points")
        print(f"   (Files scoring ≥{malware_threshold} points are marked as MALWARE)")

        # Risk levels
        risk_levels = thresholds.get('risk_levels', {})
        high_risk = risk_levels.get('high', {}).get('points_threshold', 70)
        medium_risk = risk_levels.get('medium', {}).get('points_threshold', 40)
        print(f"\n🚨 Risk Levels:")
        print(f"   HIGH:   ≥{high_risk} points")
        print(f"   MEDIUM: {medium_risk}-{high_risk-1} points")
        print(f"   LOW:    <{medium_risk} points")

        # Scanner points
        print(f"\n🔍 Scanner Point Values:")
        print(f"   YARA:                    {rules.get('yara', {}).get('points_per_match', 40)} points (can detect alone)")
        print(f"   VirusTotal (>10%):       {rules.get('virustotal', {}).get('points_if_above_threshold', 40)} points (can detect alone)")

        pe = rules.get('pe_analyzer', {}).get('thresholds', {})
        print(f"   PE High (≥70 score):     {pe.get('high', {}).get('points', 30)} points")
        print(f"   PE Moderate (≥50):       {pe.get('moderate', {}).get('points', 15)} points")

        apk = rules.get('apk_analyzer', {}).get('thresholds', {})
        print(f"   APK High (≥70 score):    {apk.get('high', {}).get('points', 30)} points")

        stat = rules.get('statistical_analysis', {}).get('thresholds', {})
        print(f"   Statistical High (≥70%): {stat.get('high', {}).get('points', 25)} points")
        print(f"   Statistical Moderate:    {stat.get('moderate', {}).get('points', 15)} points")

        doc2vec = rules.get('android_doc2vec', {}).get('thresholds', {})
        print(f"   Doc2Vec High (≥70):      {doc2vec.get('high', {}).get('points', 30)} points")
        print(f"   Doc2Vec Moderate:        {doc2vec.get('moderate', {}).get('points', 20)} points")

        print("\n" + "="*70 + "\n")

    def apply_preset(self, preset_name):
        """Apply predefined configuration preset"""
        print(f"\n🎨 Applying '{preset_name}' preset...")

        presets = {
            'balanced': {
                'name': 'Balanced (Production Default)',
                'description': 'Balanced detection with low false positive rate',
                'malware_threshold': 40,
                'yara_points': 40,
                'vt_points': 40,
                'pe_high': 30,
                'pe_mod': 15,
                'stat_high': 25,
                'stat_mod': 15,
                'doc2vec_high': 30,
                'doc2vec_mod': 20
            },
            'sensitive': {
                'name': 'High Sensitivity',
                'description': 'Detect more threats (higher false positive risk)',
                'malware_threshold': 30,  # Lower threshold
                'yara_points': 40,
                'vt_points': 40,
                'pe_high': 35,  # More weight
                'pe_mod': 20,   # More weight
                'stat_high': 30, # More weight
                'stat_mod': 20,  # More weight
                'doc2vec_high': 35,
                'doc2vec_mod': 25
            },
            'strict': {
                'name': 'Low False Positives',
                'description': 'Fewer detections but higher confidence',
                'malware_threshold': 50,  # Higher threshold
                'yara_points': 40,
                'vt_points': 40,
                'pe_high': 25,  # Less weight
                'pe_mod': 10,   # Less weight
                'stat_high': 20, # Less weight
                'stat_mod': 10,  # Less weight
                'doc2vec_high': 25,
                'doc2vec_mod': 15
            }
        }

        if preset_name not in presets:
            print(f"❌ Unknown preset: {preset_name}")
            print(f"Available presets: {', '.join(presets.keys())}")
            return False

        preset = presets[preset_name]
        print(f"   {preset['name']}")
        print(f"   {preset['description']}\n")

        # Apply settings
        self.config['detection_thresholds']['malware_threshold']['points'] = preset['malware_threshold']
        self.config['scoring_rules']['yara']['points_per_match'] = preset['yara_points']
        self.config['scoring_rules']['virustotal']['points_if_above_threshold'] = preset['vt_points']
        self.config['scoring_rules']['pe_analyzer']['thresholds']['high']['points'] = preset['pe_high']
        self.config['scoring_rules']['pe_analyzer']['thresholds']['moderate']['points'] = preset['pe_mod']
        self.config['scoring_rules']['statistical_analysis']['thresholds']['high']['points'] = preset['stat_high']
        self.config['scoring_rules']['statistical_analysis']['thresholds']['moderate']['points'] = preset['stat_mod']
        self.config['scoring_rules']['android_doc2vec']['thresholds']['high']['points'] = preset['doc2vec_high']
        self.config['scoring_rules']['android_doc2vec']['thresholds']['moderate']['points'] = preset['doc2vec_mod']

        self.config['last_updated'] = datetime.now().isoformat()
        self.save_config()
        print(f"✅ '{preset_name}' preset applied successfully")
        return True

    def set_threshold(self, value):
        """Set custom malware detection threshold"""
        if value < 0 or value > 100:
            print("❌ Threshold must be between 0 and 100")
            return False

        print(f"📊 Setting malware threshold to {value} points")
        self.config['detection_thresholds']['malware_threshold']['points'] = value
        self.config['last_updated'] = datetime.now().isoformat()
        self.save_config()
        return True

    def set_yara_points(self, value):
        """Set YARA detection points"""
        if value < 0 or value > 100:
            print("❌ Points must be between 0 and 100")
            return False

        print(f"🎯 Setting YARA points to {value}")
        self.config['scoring_rules']['yara']['points_per_match'] = value
        self.config['last_updated'] = datetime.now().isoformat()
        self.save_config()
        return True


def main():
    parser = argparse.ArgumentParser(
        description='ZIWIZ Detection Scoring Adjustment Utility',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python adjust_scoring.py --list
  python adjust_scoring.py --preset sensitive
  python adjust_scoring.py --threshold 35
  python adjust_scoring.py --backup
        '''
    )

    parser.add_argument('--list', action='store_true', help='Show current settings')
    parser.add_argument('--preset', choices=['balanced', 'sensitive', 'strict'], help='Apply configuration preset')
    parser.add_argument('--threshold', type=int, help='Set malware detection threshold (points)')
    parser.add_argument('--yara-points', type=int, help='Set YARA detection points')
    parser.add_argument('--backup', action='store_true', help='Backup current configuration')
    parser.add_argument('--restore', action='store_true', help='Restore from latest backup')

    args = parser.parse_args()

    adjuster = ScoringAdjuster()

    if not adjuster.config:
        return 1

    # No arguments - show help
    if not any(vars(args).values()):
        parser.print_help()
        return 0

    # List current settings
    if args.list:
        adjuster.show_current_settings()

    # Backup
    if args.backup:
        adjuster.backup_config()

    # Restore
    if args.restore:
        adjuster.restore_config()
        adjuster.show_current_settings()

    # Apply preset
    if args.preset:
        adjuster.backup_config()  # Auto-backup before changes
        adjuster.apply_preset(args.preset)
        adjuster.show_current_settings()

    # Set custom threshold
    if args.threshold is not None:
        adjuster.backup_config()  # Auto-backup before changes
        adjuster.set_threshold(args.threshold)
        adjuster.show_current_settings()

    # Set YARA points
    if args.yara_points is not None:
        adjuster.backup_config()  # Auto-backup before changes
        adjuster.set_yara_points(args.yara_points)
        adjuster.show_current_settings()

    return 0


if __name__ == '__main__':
    exit(main())
