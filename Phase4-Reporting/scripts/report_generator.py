#!/usr/bin/env python3
"""
ZIWIZ Phase 4 - Report Generator
Generates professional forensic reports in multiple formats (HTML, PDF, Markdown)
"""

import json
import os
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
import hashlib

try:
    from jinja2 import Environment, FileSystemLoader, Template
except ImportError:
    print("[!] jinja2 not installed. Install: pip install jinja2")
    sys.exit(1)

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.platypus import Image as RLImage
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
except ImportError:
    print("[!] reportlab not installed. Install: pip install reportlab")
    sys.exit(1)


class ReportGenerator:
    """Generate forensic reports in multiple formats"""

    # Report types
    REPORT_EXECUTIVE = 'executive'
    REPORT_TECHNICAL = 'technical'
    REPORT_COURT = 'court'
    REPORT_IOC = 'ioc'

    # Output formats
    FORMAT_HTML = 'html'
    FORMAT_PDF = 'pdf'
    FORMAT_MARKDOWN = 'md'
    FORMAT_JSON = 'json'

    def __init__(self, templates_dir: str = None):
        """
        Initialize report generator

        Args:
            templates_dir: Directory containing Jinja2 templates
        """
        self.templates_dir = templates_dir or Path(__file__).parent.parent / 'templates'

        # Create templates directory if it doesn't exist
        Path(self.templates_dir).mkdir(parents=True, exist_ok=True)

        # Initialize Jinja2 environment
        self.jinja_env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            autoescape=True
        )

        # Report metadata
        self.report_data = {
            'metadata': {},
            'case_info': {},
            'executive_summary': {},
            'technical_findings': [],
            'evidence_list': [],
            'timeline': [],
            'iocs': [],
            'mitre_techniques': [],
            'zora_predictions': [],  # ZORA AI predictions
            'threat_actors': [],     # Threat actor attribution
            'attack_timeline': [],   # Predicted attack timeline (24h)
            'recommendations': [],
            'appendix': [],
            'detection_scoring': {
                'total_score': 0,
                'risk_level': '',
                'malware_threshold': 40,
                'medium_threshold': 40,
                'high_threshold': 70,
                'breakdown': []
            },
            'statistical_analysis': {}
        }

    def set_case_info(self, case_number: str, case_name: str,
                     examiner: str, organization: str = "",
                     description: str = ""):
        """Set case information"""
        self.report_data['case_info'] = {
            'case_number': case_number,
            'case_name': case_name,
            'examiner': examiner,
            'organization': organization,
            'description': description,
            'report_date': datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
        }

    def set_executive_summary(self, summary: str, key_findings: List[str],
                             threat_level: str = "MEDIUM",
                             incident_type: str = ""):
        """Set executive summary"""
        self.report_data['executive_summary'] = {
            'summary': summary,
            'key_findings': key_findings,
            'threat_level': threat_level,
            'incident_type': incident_type,
        }

    def add_technical_finding(self, category: str, title: str,
                             description: str, severity: str = "MEDIUM",
                             evidence: List[str] = None):
        """Add technical finding"""
        finding = {
            'category': category,
            'title': title,
            'description': description,
            'severity': severity,
            'evidence': evidence or [],
            'timestamp': datetime.utcnow().isoformat() + 'Z',
        }
        self.report_data['technical_findings'].append(finding)

    def add_evidence_item(self, file_name: str, file_hash: str,
                         file_size: int, collected_date: str,
                         description: str = "", category: str = ""):
        """Add evidence item"""
        evidence = {
            'file_name': file_name,
            'file_hash': file_hash,
            'file_size': file_size,
            'collected_date': collected_date,
            'description': description,
            'category': category,
        }
        self.report_data['evidence_list'].append(evidence)

    def add_timeline_event(self, timestamp: str, event_type: str,
                          description: str, source: str = ""):
        """Add timeline event"""
        event = {
            'timestamp': timestamp,
            'event_type': event_type,
            'description': description,
            'source': source,
        }
        self.report_data['timeline'].append(event)

    def add_hybrid_analysis_data(self, ha_data: Dict):
        """
        Add Hybrid Analysis cloud sandbox results to report

        Args:
            ha_data: Hybrid Analysis scanner results from Phase 1
        """
        if not ha_data or ha_data.get('status') not in ['existing_report', 'completed']:
            return

        # Add as technical finding
        verdict = ha_data.get('verdict', 'unknown').upper()
        threat_score = ha_data.get('threat_score', 0)

        severity = 'CRITICAL' if verdict == 'MALICIOUS' else 'HIGH' if verdict == 'SUSPICIOUS' else 'INFO'

        evidence = [
            f"Verdict: {verdict}",
            f"Threat Score: {threat_score}/100",
            f"Threat Level: {ha_data.get('threat_level', 0)} (2=Malicious, 1=Suspicious, 0=Clean)",
            f"AV Detection Rate: {ha_data.get('av_detect', 0)} engines"
        ]

        if ha_data.get('vx_family'):
            evidence.append(f"Malware Family: {ha_data['vx_family']}")

        if ha_data.get('classification_tags'):
            tags = ', '.join(ha_data['classification_tags'][:5])
            evidence.append(f"Classification Tags: {tags}")

        if ha_data.get('report_url'):
            evidence.append(f"Full Report: {ha_data['report_url']}")

        description = f"Cloud-based behavioral analysis completed with verdict: {verdict}. "
        description += f"The sample was executed in an isolated Windows 10 64-bit sandbox environment. "
        description += f"Behavioral monitoring detected threat score of {threat_score}/100. "

        if ha_data.get('mitre_techniques'):
            mitre_count = len(ha_data['mitre_techniques'])
            description += f"{mitre_count} MITRE ATT&CK techniques identified. "

        if ha_data.get('signatures'):
            sig_count = len(ha_data['signatures'])
            description += f"{sig_count} behavioral signatures detected."

        self.add_technical_finding(
            category="Cloud Sandbox Analysis (Hybrid Analysis)",
            title=f"Behavioral Analysis: {verdict}",
            description=description,
            severity=severity,
            evidence=evidence
        )

        # Add MITRE techniques if present
        if ha_data.get('mitre_techniques'):
            for tech in ha_data['mitre_techniques'][:10]:  # Top 10
                # Check if not already added
                existing_ids = [t.get('id') for t in self.report_data['mitre_techniques']]
                if tech['id'] not in existing_ids:
                    self.report_data['mitre_techniques'].append({
                        'id': tech['id'],
                        'name': tech['technique'],
                        'tactic': tech['tactic']
                    })

        # Store full data for template access
        if 'hybrid_analysis' not in self.report_data:
            self.report_data['hybrid_analysis'] = {}

        self.report_data['hybrid_analysis'] = {
            'verdict': verdict,
            'threat_score': threat_score,
            'threat_level': ha_data.get('threat_level', 0),
            'av_detect': ha_data.get('av_detect', 0),
            'vx_family': ha_data.get('vx_family', ''),
            'classification_tags': ha_data.get('classification_tags', []),
            'mitre_techniques': ha_data.get('mitre_techniques', [])[:15],
            'signatures': ha_data.get('signatures', [])[:15],
            'processes': ha_data.get('processes', [])[:10],
            'network': ha_data.get('network', {}),
            'report_url': ha_data.get('report_url', ''),
            'job_id': ha_data.get('job_id', ''),
            'environment': ha_data.get('environment', ''),
            'analysis_time': ha_data.get('analysis_time', '')
        }

    def add_ioc(self, ioc_type: str, value: str, description: str = "",
               confidence: str = "MEDIUM"):
        """Add Indicator of Compromise (IOC)"""
        ioc = {
            'type': ioc_type,
            'value': value,
            'description': description,
            'confidence': confidence,
        }
        self.report_data['iocs'].append(ioc)

    def add_mitre_technique(self, technique_id: str, technique_name: str,
                           tactic: str, description: str = ""):
        """Add MITRE ATT&CK technique"""
        technique = {
            'id': technique_id,
            'name': technique_name,
            'tactic': tactic,
            'description': description,
        }
        self.report_data['mitre_techniques'].append(technique)

    def add_recommendation(self, category: str, title: str,
                          description: str, priority: str = "MEDIUM"):
        """Add security recommendation"""
        recommendation = {
            'category': category,
            'title': title,
            'description': description,
            'priority': priority,
        }
        self.report_data['recommendations'].append(recommendation)

    def load_data_from_json(self, json_file: str):
        """Load report data from JSON file"""
        with open(json_file, 'r', encoding='utf-8') as f:
            data = json.load(f)

        # Merge data into report_data
        for key, value in data.items():
            if key in self.report_data:
                if isinstance(value, list):
                    self.report_data[key].extend(value)
                elif isinstance(value, dict):
                    self.report_data[key].update(value)
                else:
                    self.report_data[key] = value

    def generate_html_report(self, output_file: str,
                            report_type: str = REPORT_TECHNICAL,
                            custom_template: str = None) -> bool:
        """
        Generate HTML report using Jinja2 templates

        Args:
            output_file: Output HTML file path
            report_type: Type of report (executive, technical, court)
            custom_template: Custom template file name

        Returns:
            True if successful
        """
        try:
            # Select template based on report type
            if custom_template:
                template_name = custom_template
            else:
                template_name = f'{report_type}_report.html'

            # Try to load template
            try:
                template = self.jinja_env.get_template(template_name)
            except:
                # Use default inline template if file not found
                template = Template(self._get_default_html_template(report_type))

            # Render template with report data
            html_content = template.render(**self.report_data)

            # Write to file
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(html_content)

            print(f"[+] HTML report generated: {output_file}")
            return True

        except Exception as e:
            print(f"[!] Error generating HTML report: {e}")
            return False

    def generate_pdf_report(self, output_file: str,
                           report_type: str = REPORT_TECHNICAL,
                           page_size = A4) -> bool:
        """
        Generate PDF report using ReportLab

        Args:
            output_file: Output PDF file path
            report_type: Type of report
            page_size: Page size (A4, letter)

        Returns:
            True if successful
        """
        try:
            # Create PDF document
            doc = SimpleDocTemplate(
                output_file,
                pagesize=page_size,
                rightMargin=72,
                leftMargin=72,
                topMargin=72,
                bottomMargin=18,
            )

            # Build PDF content
            story = []
            styles = getSampleStyleSheet()

            # Custom styles
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontSize=24,
                textColor=colors.HexColor('#1a1a1a'),
                spaceAfter=30,
                alignment=TA_CENTER,
            )

            heading_style = ParagraphStyle(
                'CustomHeading',
                parent=styles['Heading2'],
                fontSize=16,
                textColor=colors.HexColor('#2c3e50'),
                spaceAfter=12,
            )

            # Title page
            story.append(Spacer(1, 2*inch))

            if report_type == self.REPORT_EXECUTIVE:
                title = "Executive Summary Report"
            elif report_type == self.REPORT_TECHNICAL:
                title = "Technical Forensic Analysis Report"
            elif report_type == self.REPORT_COURT:
                title = "Court-Admissible Forensic Report"
            else:
                title = "Forensic Analysis Report"

            story.append(Paragraph(title, title_style))
            story.append(Spacer(1, 0.5*inch))

            # Case information
            case_info = self.report_data['case_info']
            if case_info:
                story.append(Paragraph(f"Case Number: {case_info.get('case_number', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Case Name: {case_info.get('case_name', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Examiner: {case_info.get('examiner', 'N/A')}", styles['Normal']))
                story.append(Paragraph(f"Report Date: {case_info.get('report_date', 'N/A')}", styles['Normal']))

            story.append(PageBreak())

            # File Metadata Section
            metadata = self.report_data.get('metadata', {})
            if metadata and any(metadata.values()):
                story.append(Paragraph("File Metadata", heading_style))
                story.append(Spacer(1, 0.2*inch))

                if metadata.get('file_name'):
                    story.append(Paragraph(f"<b>File Name:</b> {metadata['file_name']}", styles['Normal']))
                if metadata.get('file_path'):
                    story.append(Paragraph(f"<b>File Path:</b> {metadata['file_path']}", styles['Normal']))
                if metadata.get('file_size'):
                    story.append(Paragraph(f"<b>File Size:</b> {metadata['file_size']:,} bytes", styles['Normal']))
                if metadata.get('file_type'):
                    story.append(Paragraph(f"<b>File Type:</b> {metadata['file_type']}", styles['Normal']))
                if metadata.get('md5'):
                    story.append(Paragraph(f"<b>MD5:</b> {metadata['md5']}", styles['Normal']))
                if metadata.get('sha1'):
                    story.append(Paragraph(f"<b>SHA1:</b> {metadata['sha1']}", styles['Normal']))
                if metadata.get('sha256'):
                    story.append(Paragraph(f"<b>SHA256:</b> {metadata['sha256']}", styles['Normal']))

                # Zone Identifier
                zone_id = metadata.get('zone_identifier', {})
                if zone_id and zone_id.get('ZoneId'):
                    story.append(Spacer(1, 0.1*inch))
                    story.append(Paragraph("<b>Download Source (Zone.Identifier)</b>", styles['Heading3']))
                    zone_desc = {0: 'Local Computer', 1: 'Local Intranet', 2: 'Trusted Sites', 3: 'Internet', 4: 'Restricted Sites'}
                    story.append(Paragraph(f"Zone ID: {zone_id['ZoneId']} ({zone_desc.get(zone_id['ZoneId'], 'Unknown')})", styles['Normal']))
                    if zone_id.get('HostUrl'):
                        story.append(Paragraph(f"Download URL: {zone_id['HostUrl']}", styles['Normal']))
                    if zone_id.get('ReferrerUrl'):
                        story.append(Paragraph(f"Referrer: {zone_id['ReferrerUrl']}", styles['Normal']))

                # PE Metadata
                pe_meta = metadata.get('pe_metadata', {})
                if pe_meta:
                    story.append(Spacer(1, 0.1*inch))
                    story.append(Paragraph("<b>PE File Information</b>", styles['Heading3']))
                    if pe_meta.get('company_name'):
                        story.append(Paragraph(f"Company: {pe_meta['company_name']}", styles['Normal']))
                    if pe_meta.get('product_name'):
                        story.append(Paragraph(f"Product: {pe_meta['product_name']}", styles['Normal']))
                    if pe_meta.get('file_version'):
                        story.append(Paragraph(f"Version: {pe_meta['file_version']}", styles['Normal']))
                    if pe_meta.get('original_filename'):
                        story.append(Paragraph(f"Original Name: {pe_meta['original_filename']}", styles['Normal']))

                story.append(Spacer(1, 0.3*inch))

            # Executive Summary
            if self.report_data['executive_summary']:
                story.append(Paragraph("Executive Summary", heading_style))
                story.append(Spacer(1, 0.2*inch))

                exec_summary = self.report_data['executive_summary']
                story.append(Paragraph(exec_summary.get('summary', ''), styles['Normal']))
                story.append(Spacer(1, 0.2*inch))

                if exec_summary.get('key_findings'):
                    story.append(Paragraph("Key Findings:", styles['Heading3']))
                    for finding in exec_summary['key_findings']:
                        story.append(Paragraph(f"• {finding}", styles['Normal']))
                    story.append(Spacer(1, 0.2*inch))

                story.append(Paragraph(f"Threat Level: {exec_summary.get('threat_level', 'N/A')}", styles['Normal']))
                story.append(Spacer(1, 0.3*inch))

            # Technical Findings
            if self.report_data['technical_findings']:
                story.append(Paragraph("Technical Findings", heading_style))
                story.append(Spacer(1, 0.2*inch))

                for idx, finding in enumerate(self.report_data['technical_findings'], 1):
                    story.append(Paragraph(f"{idx}. {finding['title']}", styles['Heading3']))
                    story.append(Paragraph(f"Category: {finding['category']}", styles['Normal']))
                    story.append(Paragraph(f"Severity: {finding['severity']}", styles['Normal']))
                    story.append(Paragraph(finding['description'], styles['Normal']))
                    story.append(Spacer(1, 0.15*inch))

                story.append(Spacer(1, 0.3*inch))

            # Detection Scoring Breakdown
            detection_scoring = self.report_data.get('detection_scoring', {})
            if detection_scoring and (
                detection_scoring.get('breakdown') or detection_scoring.get('total_score')
            ):
                story.append(Paragraph("Detection Confidence Breakdown", heading_style))
                story.append(Spacer(1, 0.15*inch))

                total_score = detection_scoring.get('total_score', 0)
                risk_level = detection_scoring.get('risk_level', 'UNKNOWN').upper()
                thresholds = []
                if detection_scoring.get('malware_threshold') is not None:
                    thresholds.append(f"Malware threshold: {detection_scoring['malware_threshold']} pts")
                high_thresh = detection_scoring.get('high_threshold')
                if high_thresh is not None:
                    thresholds.append(f"HIGH risk = {high_thresh} pts")
                med_thresh = detection_scoring.get('medium_threshold')
                if med_thresh is not None:
                    thresholds.append(f"MEDIUM risk = {med_thresh} pts")

                story.append(Paragraph(
                    f"Total Score: <b>{total_score}</b> points (Risk Level: {risk_level})",
                    styles['Normal']
                ))
                if thresholds:
                    story.append(Paragraph(" / ".join(thresholds), styles['Italic']))
                story.append(Paragraph(
                    "Note: Each method reports its own 0-100 confidence, so these entries are not summed; "
                    "the total reflects the highest contributing signals.",
                    styles['Italic']
                ))
                story.append(Spacer(1, 0.1*inch))

                breakdown = detection_scoring.get('breakdown', [])
                if breakdown:
                    table_data = [['Method', 'Points', 'Solo Detection', 'Reason']]
                    for entry in breakdown:
                        table_data.append([
                            entry.get('scanner', 'Unknown'),
                            str(entry.get('points', '0')),
                            'Yes' if entry.get('can_detect_alone') else 'No',
                            entry.get('reason', 'N/A')
                        ])

                    score_table = Table(
                        table_data,
                        colWidths=[1.7*inch, 0.9*inch, 1.0*inch, 2.1*inch]
                    )
                    score_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2c3e50')),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (1, 1), (1, -1), 'CENTER'),
                        ('ALIGN', (2, 1), (2, -1), 'CENTER'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f4f6f7')),
                        ('GRID', (0, 0), (-1, -1), 0.25, colors.grey),
                    ]))
                    story.append(score_table)
                    story.append(Spacer(1, 0.2*inch))

            # Advanced Statistical Analysis
            stat_data = self.report_data.get('statistical_analysis', {})
            if stat_data:
                story.append(Paragraph("Advanced Statistical Analysis", heading_style))
                story.append(Spacer(1, 0.15*inch))

                status = stat_data.get('status', 'not_available')
                if status != 'completed':
                    story.append(Paragraph(f"Status: {status}", styles['Normal']))
                    if stat_data.get('message'):
                        story.append(Paragraph(stat_data['message'], styles['Normal']))
                    story.append(Spacer(1, 0.2*inch))
                else:
                    detected_text = "Malicious patterns detected" if stat_data.get('malware_detected') else "No malicious patterns detected"
                    story.append(Paragraph(detected_text, styles['Normal']))

                    metric_definitions = [
                        ('suspicious_score', 'Suspicious Score', lambda v: f"{v:.2f}" if isinstance(v, (int, float)) else str(v)),
                        ('total_blocks', 'Total Blocks Analyzed', lambda v: f"{int(v):,}"),
                        ('malicious_blocks', 'Malicious Blocks', lambda v: f"{int(v):,}"),
                        ('malicious_ratio', 'Malicious Block Ratio', lambda v: f"{float(v)*100:.1f}%"),
                        ('average_block_score', 'Average Block Score', lambda v: f"{float(v):.2f}"),
                        ('max_block_score', 'Max Block Score', lambda v: f"{float(v):.2f}"),
                    ]

                    metrics_table = [['Metric', 'Value']]
                    missing_metrics = []

                    for key, label, formatter in metric_definitions:
                        if key in stat_data:
                            value = stat_data.get(key)
                            try:
                                display_value = formatter(value)
                            except Exception:
                                display_value = str(value)
                            metrics_table.append([label, display_value])
                        else:
                            missing_metrics.append(label)

                    stats_table = Table(metrics_table, colWidths=[2.5*inch, 3.2*inch])
                    stats_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495e')),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('ALIGN', (1, 1), (-1, -1), 'LEFT'),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fdfefe')),
                        ('GRID', (0, 0), (-1, -1), 0.25, colors.grey),
                    ]))
                    story.append(stats_table)

                    if missing_metrics:
                        story.append(Spacer(1, 0.1*inch))
                        story.append(Paragraph("Missing Metrics:", styles['Heading3']))
                        for label in missing_metrics:
                            story.append(Paragraph(f"• {label}", styles['Normal']))

                    story.append(Spacer(1, 0.3*inch))

            # Hybrid Analysis Cloud Sandbox Section
            ha_data = self.report_data.get('hybrid_analysis', {})
            if ha_data and ha_data.get('verdict'):
                story.append(Paragraph("Hybrid Analysis - Cloud Sandbox Report", heading_style))
                story.append(Spacer(1, 0.15*inch))

                verdict = ha_data.get('verdict', 'UNKNOWN')
                threat_score = ha_data.get('threat_score', 0)
                threat_level = ha_data.get('threat_level', 0)

                # Verdict summary
                verdict_color = colors.red if verdict == 'MALICIOUS' else colors.orange if verdict == 'SUSPICIOUS' else colors.green
                verdict_style = ParagraphStyle(
                    'VerdictStyle',
                    parent=styles['Normal'],
                    textColor=verdict_color,
                    fontSize=14,
                    fontName='Helvetica-Bold'
                )
                story.append(Paragraph(f"Verdict: {verdict}", verdict_style))
                story.append(Paragraph(f"Threat Score: {threat_score}/100 | Threat Level: {threat_level}", styles['Normal']))
                story.append(Paragraph(f"AV Detections: {ha_data.get('av_detect', 0)} engines", styles['Normal']))

                if ha_data.get('vx_family'):
                    story.append(Paragraph(f"Malware Family: {ha_data['vx_family']}", styles['Normal']))

                if ha_data.get('environment'):
                    story.append(Paragraph(f"Analysis Environment: {ha_data['environment']}", styles['Italic']))

                story.append(Spacer(1, 0.15*inch))

                # MITRE ATT&CK Techniques
                if ha_data.get('mitre_techniques'):
                    story.append(Paragraph(f"MITRE ATT&CK Techniques ({len(ha_data['mitre_techniques'])} detected)", styles['Heading3']))
                    mitre_data = [['ID', 'Technique', 'Tactic', 'Indicators']]
                    for tech in ha_data['mitre_techniques'][:10]:
                        mal_count = tech.get('malicious_count', 0)
                        sus_count = tech.get('suspicious_count', 0)
                        mitre_data.append([
                            tech.get('id', 'N/A'),
                            tech.get('technique', 'N/A')[:30],
                            tech.get('tactic', 'N/A'),
                            f"M:{mal_count} S:{sus_count}"
                        ])

                    mitre_table = Table(mitre_data, colWidths=[1.0*inch, 2.5*inch, 1.5*inch, 1.0*inch])
                    mitre_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#c0392b')),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 9),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fadbd8')),
                        ('GRID', (0, 0), (-1, -1), 0.25, colors.grey),
                    ]))
                    story.append(mitre_table)
                    story.append(Spacer(1, 0.15*inch))

                # Behavioral Signatures
                if ha_data.get('signatures'):
                    story.append(Paragraph(f"Behavioral Signatures ({len(ha_data['signatures'])} detected)", styles['Heading3']))
                    high_sigs = [s for s in ha_data['signatures'] if s.get('threat_level', 0) >= 2]
                    if high_sigs:
                        story.append(Paragraph(f"High Threat Signatures ({len(high_sigs)}):", styles['Normal']))
                        for sig in high_sigs[:8]:
                            story.append(Paragraph(f"• {sig.get('name', 'N/A')}", styles['Normal']))
                    story.append(Spacer(1, 0.15*inch))

                # Process Activity
                if ha_data.get('processes'):
                    story.append(Paragraph(f"Process Activity ({len(ha_data['processes'])} processes)", styles['Heading3']))
                    for proc in ha_data['processes'][:5]:
                        story.append(Paragraph(f"• {proc.get('name', 'N/A')}", styles['Normal']))
                        if proc.get('command_line'):
                            cmd = proc['command_line'][:60] + '...' if len(proc['command_line']) > 60 else proc['command_line']
                            story.append(Paragraph(f"  CMD: {cmd}", styles['Italic']))
                    story.append(Spacer(1, 0.15*inch))

                # Network Activity
                network = ha_data.get('network', {})
                if network and network.get('total_connections', 0) > 0:
                    story.append(Paragraph("Network Activity", styles['Heading3']))
                    story.append(Paragraph(f"Total Connections: {network.get('total_connections', 0)}", styles['Normal']))
                    if network.get('domains'):
                        story.append(Paragraph(f"Domains Contacted: {', '.join(network['domains'][:5])}", styles['Normal']))
                    if network.get('hosts'):
                        story.append(Paragraph(f"IP Addresses: {', '.join(network['hosts'][:5])}", styles['Normal']))
                    story.append(Spacer(1, 0.15*inch))

                # Report URL
                if ha_data.get('report_url'):
                    story.append(Paragraph(f"Full Report: {ha_data['report_url']}", styles['Italic']))

                story.append(Spacer(1, 0.3*inch))

            # Evidence List
            if self.report_data['evidence_list']:
                story.append(Paragraph("Evidence Inventory", heading_style))
                story.append(Spacer(1, 0.2*inch))

                # Create table data
                evidence_data = [['File Name', 'Hash (SHA-256)', 'Size', 'Collected']]
                for item in self.report_data['evidence_list']:
                    evidence_data.append([
                        item['file_name'],
                        item['file_hash'][:16] + '...',
                        str(item['file_size']),
                        item['collected_date']
                    ])

                # Create table
                evidence_table = Table(evidence_data, colWidths=[2*inch, 2*inch, 1*inch, 1.5*inch])
                evidence_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ]))
                story.append(evidence_table)
                story.append(Spacer(1, 0.3*inch))

            # Timeline
            if self.report_data['timeline']:
                story.append(Paragraph("Timeline of Events", heading_style))
                story.append(Spacer(1, 0.2*inch))

                # Sort timeline by timestamp
                sorted_timeline = sorted(self.report_data['timeline'],
                                       key=lambda x: x['timestamp'])

                # Show all timeline events (or limit to reasonable number like 100)
                display_limit = min(len(sorted_timeline), 100)
                for event in sorted_timeline[:display_limit]:
                    story.append(Paragraph(
                        f"{event['timestamp']} - {event['event_type']}: {event['description']}",
                        styles['Normal']
                    ))
                    story.append(Spacer(1, 0.1*inch))

                if len(sorted_timeline) > display_limit:
                    story.append(Paragraph(
                        f"... and {len(sorted_timeline) - display_limit} more events (see JSON export for complete timeline)",
                        styles['Italic']
                    ))

                story.append(Spacer(1, 0.3*inch))

            # Hybrid attack path reconstruction
            hybrid_path = self.report_data.get('hybrid_attack_path', {})
            if hybrid_path:
                story.append(Paragraph("Hybrid Attack Path Reconstruction", heading_style))
                story.append(Spacer(1, 0.2*inch))
                status = hybrid_path.get('status', 'unknown').upper()
                if hybrid_path.get('status') == 'completed' and hybrid_path.get('attack_path'):
                    attack_path = hybrid_path['attack_path']
                    node_count = len(attack_path.get('nodes', []))
                    edge_count = len(attack_path.get('edges', []))
                    story.append(Paragraph(
                        f"Status: {status} | Nodes: {node_count} | Edges: {edge_count}",
                        styles['Normal']
                    ))
                    story.append(Paragraph(
                        f"Timeline: {attack_path.get('start_time', 'Unknown')} ? {attack_path.get('end_time', 'Unknown')}",
                        styles['Normal']
                    ))
                    story.append(Spacer(1, 0.1*inch))
                    descriptions = attack_path.get('description', [])[:10]
                    if descriptions:
                        story.append(Paragraph("Key Steps:", styles['Heading3']))
                        for step in descriptions:
                            story.append(Paragraph(f"- {step}", styles['Normal']))
                    if len(attack_path.get('description', [])) > 10:
                        story.append(Paragraph(
                            f"... and {len(attack_path['description']) - 10} more steps",
                            styles['Italic']
                        ))
                else:
                    reason = hybrid_path.get('reason') or hybrid_path.get('error') or 'Hybrid analysis unavailable'
                    story.append(Paragraph(f"Status: {status} - {reason}", styles['Normal']))

                story.append(Spacer(1, 0.3*inch))

            # Hex Dump (Forensic Analysis)
            if self.report_data.get('hex_dump'):
                hex_data = self.report_data['hex_dump']
                if hex_data.get('hex_dump'):
                    story.append(PageBreak())
                    story.append(Paragraph("Hex Dump - Forensic Analysis", heading_style))
                    story.append(Spacer(1, 0.2*inch))

                    story.append(Paragraph(
                        f"First {hex_data.get('bytes_dumped', 0)} bytes of {hex_data.get('total_file_size', 0)} total bytes",
                        styles['Normal']
                    ))
                    story.append(Spacer(1, 0.1*inch))

                    # Analysis summary
                    analysis = hex_data.get('analysis', {})
                    if analysis:
                        story.append(Paragraph("<b>Analysis Summary</b>", styles['Heading3']))
                        summary_items = []
                        if analysis.get('file_signature'):
                            summary_items.append(f"File Signature: {analysis['file_signature']}")
                        if analysis.get('file_type_detected'):
                            summary_items.append(f"Detected File Type: {analysis['file_type_detected']}")
                        if analysis.get('entropy_analysis'):
                            summary_items.append(f"Entropy: {analysis['entropy_analysis']}")
                        if summary_items:
                            for item in summary_items:
                                story.append(Paragraph(item, styles['Normal']))
                            story.append(Spacer(1, 0.1*inch))

                        # Suspicious strings
                        sus_strings = analysis.get('suspicious_strings', [])
                        if sus_strings:
                            story.append(Paragraph("Suspicious Strings:", styles['Heading3']))
                            for s in sus_strings[:10]:
                                story.append(Paragraph(f"- {s}", styles['Normal']))
                            if len(sus_strings) > 10:
                                story.append(Paragraph(
                                    f"... and {len(sus_strings) - 10} more",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))

                        # URLs/IPs
                        urls = analysis.get('embedded_urls', [])
                        if urls:
                            story.append(Paragraph("Embedded URLs:", styles['Heading3']))
                            for url in urls[:10]:
                                story.append(Paragraph(f"- {url}", styles['Normal']))
                            if len(urls) > 10:
                                story.append(Paragraph(
                                    f"... and {len(urls) - 10} more URLs",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))

                        ips = analysis.get('embedded_ips', [])
                        if ips:
                            story.append(Paragraph("Embedded IPs:", styles['Heading3']))
                            for ip in ips[:10]:
                                story.append(Paragraph(f"- {ip}", styles['Normal']))
                            if len(ips) > 10:
                                story.append(Paragraph(
                                    f"... and {len(ips) - 10} more IPs",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))

                        commands = analysis.get('suspicious_commands', [])
                        if commands:
                            story.append(Paragraph("Suspicious Commands:", styles['Heading3']))
                            for cmd in commands[:10]:
                                story.append(Paragraph(f"- {cmd}", styles['Normal']))
                            if len(commands) > 10:
                                story.append(Paragraph(
                                    f"... and {len(commands) - 10} more commands",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))

                        decoded = analysis.get('decoded_strings', [])
                        if decoded:
                            story.append(Paragraph("Decoded Base64 Payloads:", styles['Heading3']))
                            for entry in decoded[:5]:
                                story.append(Paragraph(
                                    f"<b>Encoded:</b> {entry.get('encoded', '')}",
                                    styles['Normal']
                                ))
                                story.append(Paragraph(
                                    f"<b>Decoded:</b> {entry.get('decoded', '')}",
                                    styles['Normal']
                                ))
                                story.append(Spacer(1, 0.05*inch))
                            if len(decoded) > 5:
                                story.append(Paragraph(
                                    f"... and {len(decoded) - 5} more decoded snippets",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))

                        patterns = analysis.get('suspicious_patterns', [])
                        if patterns:
                            story.append(Paragraph("Suspicious Patterns:", styles['Heading3']))
                            for p in patterns:
                                story.append(Paragraph(f"- {p}", styles['Normal']))
                            story.append(Spacer(1, 0.1*inch))

                        malicious_lines = analysis.get('malicious_code_lines', [])
                        if malicious_lines:
                            story.append(Paragraph("Malicious Code Indicators:", styles['Heading3']))
                            table_data = [['Offset', 'Pattern', 'Description', 'ASCII']]
                            for line in malicious_lines[:10]:
                                table_data.append([
                                    line.get('offset', ''),
                                    line.get('pattern', ''),
                                    line.get('description', ''),
                                    line.get('ascii', '')[:30]
                                ])
                            indicator_table = Table(table_data, colWidths=[1*inch, 1.5*inch, 2.5*inch, 2*inch])
                            indicator_table.setStyle(TableStyle([
                                ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
                                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                                ('FONTSIZE', (0, 0), (-1, -1), 8),
                                ('GRID', (0, 0), (-1, -1), 0.5, colors.darkgrey),
                                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                            ]))
                            story.append(indicator_table)
                            if len(malicious_lines) > 10:
                                story.append(Paragraph(
                                    f"... and {len(malicious_lines) - 10} more indicators",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))

                        disassembly = analysis.get('disassembly', {})
                        instructions = disassembly.get('instructions', [])
                        if instructions:
                            story.append(Paragraph("Disassembly Preview:", styles['Heading3']))
                            story.append(Paragraph(
                                f"Architecture: {disassembly.get('architecture', 'Unknown')}",
                                styles['Normal']
                            ))
                            dis_table = [['Offset', 'Bytes', 'Instruction']]
                            for insn in instructions[:15]:
                                dis_table.append([
                                    insn.get('offset', ''),
                                    insn.get('bytes', '')[:16],
                                    f"{insn.get('mnemonic', '')} {insn.get('operands', '')}"
                                ])
                            dis_tbl = Table(dis_table, colWidths=[1*inch, 1.5*inch, 3.5*inch])
                            dis_tbl.setStyle(TableStyle([
                                ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
                                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                                ('FONTSIZE', (0, 0), (-1, -1), 8),
                                ('GRID', (0, 0), (-1, -1), 0.5, colors.darkgrey),
                                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                            ]))
                            story.append(dis_tbl)
                            if len(instructions) > 15:
                                story.append(Paragraph(
                                    f"... and {len(instructions) - 15} more instructions",
                                    styles['Italic']
                                ))
                            story.append(Spacer(1, 0.1*inch))
                        elif disassembly.get('error') == 'capstone_not_installed':
                            story.append(Paragraph(
                                "Disassembly preview unavailable (install capstone to enable).",
                                styles['Italic']
                            ))

                    # Monospace style for hex dump
                    hex_style = ParagraphStyle(
                        'HexDump',
                        parent=styles['Code'],
                        fontName='Courier',
                        fontSize=8,
                        leading=10,
                        leftIndent=0
                    )

                    # Split hex dump into lines to avoid overflow
                    hex_lines = hex_data['hex_dump'].split('\n')
                    for line in hex_lines[:50]:  # Limit to 50 lines for PDF
                        story.append(Paragraph(line.replace(' ', '&nbsp;'), hex_style))

                    if len(hex_lines) > 50:
                        story.append(Spacer(1, 0.1*inch))
                        story.append(Paragraph(
                            f"... and {len(hex_lines) - 50} more lines (see JSON/Markdown for complete dump)",
                            styles['Italic']
                        ))

                    story.append(Spacer(1, 0.3*inch))

            # IOCs
            if self.report_data['iocs']:
                story.append(Paragraph("Indicators of Compromise (IOCs)", heading_style))
                story.append(Spacer(1, 0.2*inch))

                # Show all IOCs (limit to 200 for PDF size)
                display_limit = min(len(self.report_data['iocs']), 200)
                ioc_data = [['Type', 'Value', 'Confidence']]
                for ioc in self.report_data['iocs'][:display_limit]:
                    ioc_data.append([
                        ioc['type'],
                        ioc['value'][:50] if len(ioc['value']) > 50 else ioc['value'],
                        ioc['confidence']
                    ])

                ioc_table = Table(ioc_data, colWidths=[1.5*inch, 3.5*inch, 1.5*inch])
                ioc_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ]))
                story.append(ioc_table)

                if len(self.report_data['iocs']) > display_limit:
                    story.append(Spacer(1, 0.1*inch))
                    story.append(Paragraph(
                        f"... and {len(self.report_data['iocs']) - display_limit} more IOCs (see JSON export for complete list)",
                        styles['Italic']
                    ))

                story.append(Spacer(1, 0.3*inch))

            # MITRE ATT&CK Techniques
            if self.report_data['mitre_techniques']:
                story.append(Paragraph("MITRE ATT&CK Techniques", heading_style))
                story.append(Spacer(1, 0.2*inch))

                for technique in self.report_data['mitre_techniques']:
                    story.append(Paragraph(
                        f"{technique['id']} - {technique['name']} ({technique['tactic']})",
                        styles['Normal']
                    ))
                    if technique.get('description'):
                        story.append(Paragraph(technique['description'], styles['Normal']))
                    story.append(Spacer(1, 0.1*inch))

                story.append(Spacer(1, 0.3*inch))

            # ZORA AI Predictions (NEW SECTION)
            if self.report_data.get('zora_predictions'):
                story.append(PageBreak())
                story.append(Paragraph("ZORA AI Predictions", heading_style))
                story.append(Spacer(1, 0.2*inch))

                # Add intro text
                intro_style = ParagraphStyle(
                    'Intro',
                    parent=styles['Normal'],
                    fontSize=11,
                    textColor=colors.HexColor('#666666'),
                    spaceAfter=12
                )
                story.append(Paragraph(
                    "ZORA (Zero-day Offensive Risk Analyzer) uses ensemble machine learning trained on 6,236 "
                    "cyber threat intelligence reports to predict the next techniques attackers are likely to use "
                    "based on observed behaviors.",
                    intro_style
                ))
                story.append(Spacer(1, 0.2*inch))

                # Predictions table
                predictions = self.report_data['zora_predictions']
                if isinstance(predictions, list) and predictions:
                    pred_data = [['Technique ID', 'Technique Name', 'Probability', 'Support']]
                    for pred in predictions[:20]:  # Top 20 predictions
                        support = pred.get('support_count') or pred.get('supporting_count')
                        if support is None:
                            support = len(pred.get('supporting_techniques', [])) or "-"
                        pred_data.append([
                            pred.get('technique_id', 'N/A'),
                            pred.get('technique_name', 'N/A')[:30],
                            f"{pred.get('probability', 0):.1%}",
                            support
                        ])

                    pred_table = Table(pred_data, colWidths=[1.1*inch, 2.4*inch, 1.0*inch, 1.0*inch])
                    pred_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ]))
                    story.append(pred_table)
                    story.append(Spacer(1, 0.3*inch))

            # Threat Actor Attribution (NEW SECTION)
            if self.report_data.get('threat_actors'):
                story.append(Paragraph("Threat Actor Attribution", heading_style))
                story.append(Spacer(1, 0.2*inch))

                story.append(Paragraph(
                    "Based on technique patterns, ZORA identified potential threat actors:",
                    styles['Normal']
                ))
                story.append(Spacer(1, 0.15*inch))

                actors = self.report_data['threat_actors']
                if isinstance(actors, list):
                    actor_data = [['Actor Name', 'Confidence', 'Match %', 'Techniques']]
                    for actor in actors[:10]:  # Top 10 actors
                        actor_data.append([
                            actor.get('actor_name', 'N/A'),
                            f"{actor.get('confidence', 0):.0%}",
                            f"{actor.get('match_percentage', 0):.1f}%",
                            str(actor.get('technique_count', 0))
                        ])

                    actor_table = Table(actor_data, colWidths=[2.5*inch, 1.5*inch, 1.5*inch, 1*inch])
                    actor_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black),
                    ]))
                    story.append(actor_table)
                    story.append(Spacer(1, 0.3*inch))

            # Predicted Attack Timeline (NEW SECTION)
            if self.report_data.get('attack_timeline'):
                story.append(Paragraph("Predicted Attack Timeline (24 hours)", heading_style))
                story.append(Spacer(1, 0.2*inch))

                story.append(Paragraph(
                    "ZORA predicts when attackers will execute each technique based on kill chain phases and historical attack patterns:",
                    styles['Normal']
                ))
                story.append(Spacer(1, 0.15*inch))

                # Timeline table
                timeline_events = self.report_data['attack_timeline']
                if isinstance(timeline_events, list) and timeline_events:
                    timeline_data = [['Time (hours)', 'Technique', 'Phase', 'Probability']]
                    for event in timeline_events[:20]:  # Top 20 timeline events
                        timeline_data.append([
                            f"+{event.get('time_from_start_hours', 0):.1f}h",
                            f"{event.get('technique_id', 'N/A')} - {event.get('name', 'N/A')[:30]}",
                            event.get('phase', 'unknown'),
                            f"{event.get('probability', 0):.0%}"
                        ])

                    timeline_table = Table(timeline_data, colWidths=[1*inch, 3.5*inch, 1.5*inch, 1*inch])
                    timeline_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black),
                    ]))
                    story.append(timeline_table)
                    story.append(Spacer(1, 0.3*inch))

            # Recommendations
            if self.report_data['recommendations']:
                story.append(Paragraph("Recommendations", heading_style))
                story.append(Spacer(1, 0.2*inch))

                for idx, rec in enumerate(self.report_data['recommendations'], 1):
                    story.append(Paragraph(f"{idx}. {rec['title']} (Priority: {rec['priority']})", styles['Heading3']))
                    story.append(Paragraph(rec['description'], styles['Normal']))

                    # Add "Prevents" info if available
                    if rec.get('prevents'):
                        story.append(Paragraph(f"<i>Prevents: {rec['prevents']}</i>", styles['Italic']))

                    story.append(Spacer(1, 0.15*inch))

            # Build PDF
            doc.build(story)

            print(f"[+] PDF report generated: {output_file}")
            return True

        except Exception as e:
            print(f"[!] Error generating PDF report: {e}")
            import traceback
            traceback.print_exc()
            return False

    def generate_markdown_report(self, output_file: str,
                                report_type: str = REPORT_TECHNICAL) -> bool:
        """
        Generate Markdown report

        Args:
            output_file: Output Markdown file path
            report_type: Type of report

        Returns:
            True if successful
        """
        try:
            lines = []

            # Title
            if report_type == self.REPORT_EXECUTIVE:
                lines.append("# Executive Summary Report\n")
            elif report_type == self.REPORT_TECHNICAL:
                lines.append("# Technical Forensic Analysis Report\n")
            elif report_type == self.REPORT_COURT:
                lines.append("# Court-Admissible Forensic Report\n")
            else:
                lines.append("# Forensic Analysis Report\n")

            # Case Information
            case_info = self.report_data['case_info']
            if case_info:
                lines.append("\n## Case Information\n")
                lines.append(f"- **Case Number:** {case_info.get('case_number', 'N/A')}\n")
                lines.append(f"- **Case Name:** {case_info.get('case_name', 'N/A')}\n")
                lines.append(f"- **Examiner:** {case_info.get('examiner', 'N/A')}\n")
                lines.append(f"- **Organization:** {case_info.get('organization', 'N/A')}\n")
                lines.append(f"- **Report Date:** {case_info.get('report_date', 'N/A')}\n")

            # File Metadata
            metadata = self.report_data.get('metadata', {})
            if metadata and any(metadata.values()):
                lines.append("\n## File Metadata\n")
                if metadata.get('file_name'):
                    lines.append(f"- **File Name:** {metadata['file_name']}\n")
                if metadata.get('file_path'):
                    lines.append(f"- **File Path:** {metadata['file_path']}\n")
                if metadata.get('file_size'):
                    lines.append(f"- **File Size:** {metadata['file_size']:,} bytes\n")
                if metadata.get('file_type'):
                    lines.append(f"- **File Type:** {metadata['file_type']}\n")
                if metadata.get('md5'):
                    lines.append(f"- **MD5:** {metadata['md5']}\n")
                if metadata.get('sha1'):
                    lines.append(f"- **SHA1:** {metadata['sha1']}\n")
                if metadata.get('sha256'):
                    lines.append(f"- **SHA256:** {metadata['sha256']}\n")

                # Zone Identifier (Download Source)
                zone_id = metadata.get('zone_identifier', {})
                if zone_id:
                    lines.append(f"\n### Download Source (Zone.Identifier)\n")
                    if zone_id.get('ZoneId'):
                        zone_desc = {0: 'Local Computer', 1: 'Local Intranet', 2: 'Trusted Sites', 3: 'Internet', 4: 'Restricted Sites'}
                        lines.append(f"- **Zone ID:** {zone_id['ZoneId']} ({zone_desc.get(zone_id['ZoneId'], 'Unknown')})\n")
                    if zone_id.get('HostUrl'):
                        lines.append(f"- **Download URL:** {zone_id['HostUrl']}\n")
                    if zone_id.get('ReferrerUrl'):
                        lines.append(f"- **Referrer:** {zone_id['ReferrerUrl']}\n")

                # PE Metadata
                pe_meta = metadata.get('pe_metadata', {})
                if pe_meta:
                    lines.append(f"\n### PE File Information\n")
                    if pe_meta.get('company_name'):
                        lines.append(f"- **Company:** {pe_meta['company_name']}\n")
                    if pe_meta.get('product_name'):
                        lines.append(f"- **Product:** {pe_meta['product_name']}\n")
                    if pe_meta.get('file_version'):
                        lines.append(f"- **Version:** {pe_meta['file_version']}\n")
                    if pe_meta.get('original_filename'):
                        lines.append(f"- **Original Name:** {pe_meta['original_filename']}\n")

            # Executive Summary
            exec_summary = self.report_data['executive_summary']
            if exec_summary:
                lines.append("\n## Executive Summary\n")
                lines.append(f"{exec_summary.get('summary', '')}\n")

                if exec_summary.get('key_findings'):
                    lines.append("\n### Key Findings\n")
                    for finding in exec_summary['key_findings']:
                        lines.append(f"- {finding}\n")

                lines.append(f"\n**Threat Level:** {exec_summary.get('threat_level', 'N/A')}\n")
                lines.append(f"**Incident Type:** {exec_summary.get('incident_type', 'N/A')}\n")

            # Technical Findings
            if self.report_data['technical_findings']:
                lines.append("\n## Technical Findings\n")
                for idx, finding in enumerate(self.report_data['technical_findings'], 1):
                    lines.append(f"\n### {idx}. {finding['title']}\n")
                    lines.append(f"- **Category:** {finding['category']}\n")
                    lines.append(f"- **Severity:** {finding['severity']}\n")
                    lines.append(f"- **Description:** {finding['description']}\n")

            # Evidence List
            if self.report_data['evidence_list']:
                lines.append("\n## Evidence Inventory\n")
                lines.append("| File Name | Hash (SHA-256) | Size | Collected |\n")
                lines.append("|-----------|----------------|------|----------|\n")
                for item in self.report_data['evidence_list']:
                    lines.append(f"| {item['file_name']} | {item['file_hash'][:16]}... | {item['file_size']} | {item['collected_date']} |\n")

            # Timeline
            if self.report_data['timeline']:
                lines.append("\n## Timeline of Events\n")
                sorted_timeline = sorted(self.report_data['timeline'], key=lambda x: x['timestamp'])
                for event in sorted_timeline:
                    lines.append(f"- **{event['timestamp']}** - {event['event_type']}: {event['description']}\n")

            hybrid_path = self.report_data.get('hybrid_attack_path', {})
            if hybrid_path:
                lines.append("\n## Hybrid Attack Path Reconstruction\n")
                status = hybrid_path.get('status', 'unknown').upper()
                if hybrid_path.get('status') == 'completed' and hybrid_path.get('attack_path'):
                    attack_path = hybrid_path['attack_path']
                    node_count = len(attack_path.get('nodes', []))
                    edge_count = len(attack_path.get('edges', []))
                    lines.append(f"- **Status:** {status}\n")
                    lines.append(f"- **Nodes:** {node_count} | **Edges:** {edge_count}\n")
                    lines.append(f"- **Timeline:** {attack_path.get('start_time', 'Unknown')} ? {attack_path.get('end_time', 'Unknown')}\n")
                    descriptions = attack_path.get('description', [])[:10]
                    if descriptions:
                        lines.append("\n**Key Steps**\n")
                        for step in descriptions:
                            lines.append(f"- {step}\n")
                    if len(attack_path.get('description', [])) > 10:
                        lines.append(f"... and {len(attack_path['description']) - 10} more steps\n")
                else:
                    reason = hybrid_path.get('reason') or hybrid_path.get('error') or 'Hybrid analysis unavailable'
                    lines.append(f"- **Status:** {status} ({reason})\n")

            # Hex Dump (Forensic Analysis)
            if self.report_data.get('hex_dump'):
                hex_data = self.report_data['hex_dump']
                if hex_data.get('hex_dump'):
                    lines.append("\n## Hex Dump (First 512 Bytes)\n")
                    lines.append(f"**Bytes Dumped:** {hex_data.get('bytes_dumped', 0)} / {hex_data.get('total_file_size', 0)} total\n\n")

                    analysis = hex_data.get('analysis', {})
                    if analysis:
                        lines.append("### Analysis Summary\n")
                        if analysis.get('file_signature'):
                            lines.append(f"- File Signature: {analysis['file_signature']}\n")
                        if analysis.get('file_type_detected'):
                            lines.append(f"- Detected File Type: {analysis['file_type_detected']}\n")
                        if analysis.get('entropy_analysis'):
                            lines.append(f"- Entropy: {analysis['entropy_analysis']}\n")

                        sus_strings = analysis.get('suspicious_strings', [])
                        if sus_strings:
                            lines.append("\n**Suspicious Strings**\n")
                            for s in sus_strings[:10]:
                                lines.append(f"- {s}\n")
                            if len(sus_strings) > 10:
                                lines.append(f"... and {len(sus_strings) - 10} more\n")

                        urls = analysis.get('embedded_urls', [])
                        if urls:
                            lines.append("\n**Embedded URLs**\n")
                            for url in urls[:10]:
                                lines.append(f"- {url}\n")
                            if len(urls) > 10:
                                lines.append(f"... and {len(urls) - 10} more URLs\n")

                        ips = analysis.get('embedded_ips', [])
                        if ips:
                            lines.append("\n**Embedded IPs**\n")
                            for ip in ips[:10]:
                                lines.append(f"- {ip}\n")
                            if len(ips) > 10:
                                lines.append(f"... and {len(ips) - 10} more IPs\n")

                        commands = analysis.get('suspicious_commands', [])
                        if commands:
                            lines.append("\n**Suspicious Commands**\n")
                            for cmd in commands[:10]:
                                lines.append(f"- {cmd}\n")
                            if len(commands) > 10:
                                lines.append(f"... and {len(commands) - 10} more commands\n")

                        decoded = analysis.get('decoded_strings', [])
                        if decoded:
                            lines.append("\n**Decoded Base64 Payloads**\n")
                            for entry in decoded[:5]:
                                lines.append(f"- Encoded: `{entry.get('encoded', '')}`\n")
                                lines.append(f"  - Decoded: {entry.get('decoded', '')}\n")
                            if len(decoded) > 5:
                                lines.append(f"... and {len(decoded) - 5} more decoded snippets\n")

                        patterns = analysis.get('suspicious_patterns', [])
                        if patterns:
                            lines.append("\n**Suspicious Patterns**\n")
                            for p in patterns:
                                lines.append(f"- {p}\n")

                    lines.append("```\n")
                    lines.append(hex_data['hex_dump'])
                    lines.append("\n```\n")

                    # Show malicious code lines if found
                    malicious_lines = analysis.get('malicious_code_lines', [])
                    if malicious_lines:
                        lines.append("\n### ?? Malicious Code Indicators Found\n")
                        lines.append(f"**Total Indicators:** {len(malicious_lines)}\n\n")
                        lines.append("| Offset | Pattern | Description | Hex Dump | ASCII |\n")
                        lines.append("|--------|---------|-------------|----------|-------|\n")
                        for line in malicious_lines[:20]:  # Show top 20
                            pattern = line.get('pattern', 'N/A')
                            desc = line.get('description', 'N/A')
                            offset = line.get('offset', '0x00000000')
                            hex_str = line.get('hex', '')[:40]  # Limit hex display
                            ascii_str = line.get('ascii', '')[:20]  # Limit ASCII display
                            lines.append(f"| `{offset}` | `{pattern}` | {desc} | `{hex_str}...` | `{ascii_str}` |\n")


                    disassembly = analysis.get('disassembly', {})
                    instructions = disassembly.get('instructions', [])
                    if instructions:
                        lines.append("\n### Disassembly Preview\n")
                        lines.append(f"Architecture: {disassembly.get('architecture', 'Unknown')}\n\n")
                        lines.append("| Offset | Bytes | Instruction |\n")
                        lines.append("|--------|-------|-------------|\n")
                        for insn in instructions[:20]:
                            lines.append(f"| {insn.get('offset', '')} | {insn.get('bytes', '')[:16]} | {insn.get('mnemonic', '')} {insn.get('operands', '')} |\n")
                        if len(instructions) > 20:
                            lines.append(f"... and {len(instructions) - 20} more instructions\n")
                    elif disassembly.get('error') == 'capstone_not_installed':
                        lines.append("\n*Disassembly preview unavailable (install capstone to enable).* \n")

            # IOCs
            if self.report_data['iocs']:
                lines.append("\n## Indicators of Compromise (IOCs)\n")
                lines.append("| Type | Value | Confidence |\n")
                lines.append("|------|-------|------------|\n")
                for ioc in self.report_data['iocs']:
                    lines.append(f"| {ioc['type']} | {ioc['value']} | {ioc['confidence']} |\n")

            # MITRE ATT&CK
            if self.report_data['mitre_techniques']:
                lines.append("\n## MITRE ATT&CK Techniques\n")
                for technique in self.report_data['mitre_techniques']:
                    lines.append(f"- **{technique['id']}** - {technique['name']} ({technique['tactic']})\n")
                    if technique.get('description'):
                        lines.append(f"  - {technique['description']}\n")

            # ZORA Predictions
            if self.report_data.get('zora_predictions'):
                lines.append("\n## ZORA AI Predictions (Next Likely Techniques)\n")

                for idx, pred in enumerate(self.report_data['zora_predictions'][:10], 1):
                    prob_pct = int(pred.get('probability', 0) * 100)
                    lines.append(f"\n### {idx}. {pred.get('technique_name', 'N/A')} ({prob_pct}% probability)\n")
                    lines.append(f"- **Technique ID:** {pred.get('technique_id', 'N/A')}\n")
                    lines.append(f"- **Reasoning:** {pred.get('reasoning', 'N/A')}\n")
                    support = pred.get('support_count') or pred.get('supporting_count') or len(pred.get('supporting_techniques', []))
                    supporting = pred.get('supporting_techniques', [])
                    if supporting:
                        lines.append(f"- **Supporting Techniques ({support}):** {', '.join(supporting[:5])}\n")
                    else:
                        lines.append(f"- **Supporting Techniques:** {support}\n")
            # Threat Actors
            if self.report_data.get('threat_actors'):
                lines.append("\n## Threat Actor Attribution\n")
                lines.append("| Rank | Actor Name | Confidence | Match % | Techniques |\n")
                lines.append("|------|------------|------------|---------|------------|\n")
                for idx, actor in enumerate(self.report_data['threat_actors'][:10], 1):
                    lines.append(f"| {idx} | {actor.get('actor_name', 'N/A')} | {actor.get('confidence', 0):.0%} | {actor.get('match_percentage', 0):.1f}% | {actor.get('technique_count', 0)} |\n")

            # Attack Timeline
            if self.report_data.get('attack_timeline'):
                lines.append("\n## Predicted Attack Timeline (24 hours)\n")
                lines.append("ZORA predicts when attackers will execute each technique:\n\n")
                lines.append("| Time | Technique | Phase | Probability |\n")
                lines.append("|------|-----------|-------|-------------|\n")
                for event in self.report_data['attack_timeline'][:15]:
                    time_hrs = event.get('time_from_start_hours', 0)
                    lines.append(f"| +{time_hrs:.1f}h | {event.get('technique_id', 'N/A')} - {event.get('name', 'N/A')[:40]} | {event.get('phase', 'unknown')} | {event.get('probability', 0):.0%} |\n")

            # Recommendations
            if self.report_data['recommendations']:
                lines.append("\n## Recommendations\n")
                for idx, rec in enumerate(self.report_data['recommendations'], 1):
                    lines.append(f"\n### {idx}. {rec['title']} (Priority: {rec['priority']})\n")
                    lines.append(f"{rec['description']}\n")

            # Write to file
            with open(output_file, 'w', encoding='utf-8') as f:
                f.writelines(lines)

            print(f"[+] Markdown report generated: {output_file}")
            return True

        except Exception as e:
            print(f"[!] Error generating Markdown report: {e}")
            return False

    def export_to_json(self, output_file: str) -> bool:
        """Export report data to JSON"""
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(self.report_data, f, indent=2)

            print(f"[+] JSON report exported: {output_file}")
            return True

        except Exception as e:
            print(f"[!] Error exporting JSON: {e}")
            return False

    def _get_default_html_template(self, report_type: str) -> str:
        """Get default HTML template"""
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forensic Report - {{ case_info.case_name }}</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            color: #333;
        }
        h1 { color: #1a1a1a; border-bottom: 3px solid #2c3e50; padding-bottom: 10px; }
        h2 { color: #2c3e50; border-bottom: 1px solid #ccc; padding-bottom: 5px; margin-top: 30px; }
        h3 { color: #34495e; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th { background-color: #2c3e50; color: white; padding: 12px; text-align: left; }
        td { padding: 10px; border: 1px solid #ddd; }
        tr:nth-child(even) { background-color: #f9f9f9; }
        .severity-high { color: #e74c3c; font-weight: bold; }
        .severity-medium { color: #f39c12; font-weight: bold; }
        .severity-low { color: #27ae60; font-weight: bold; }
        .case-info { background-color: #ecf0f1; padding: 15px; border-radius: 5px; margin: 20px 0; }
        .finding { background-color: #fff; border-left: 4px solid #3498db; padding: 15px; margin: 10px 0; }
    </style>
</head>
<body>
    <h1>{{ case_info.case_name or 'Forensic Analysis Report' }}</h1>

    <div class="case-info">
        <h2>Case Information</h2>
        <p><strong>Case Number:</strong> {{ case_info.case_number }}</p>
        <p><strong>Examiner:</strong> {{ case_info.examiner }}</p>
        <p><strong>Report Date:</strong> {{ case_info.report_date }}</p>
    </div>

    {% if metadata %}
    <h2>File Metadata</h2>
    <div class="case-info">
        {% if metadata.file_name %}<p><strong>File Name:</strong> {{ metadata.file_name }}</p>{% endif %}
        {% if metadata.file_path %}<p><strong>File Path:</strong> {{ metadata.file_path }}</p>{% endif %}
        {% if metadata.file_size %}<p><strong>File Size:</strong> {{ metadata.file_size }} bytes</p>{% endif %}
        {% if metadata.file_type %}<p><strong>File Type:</strong> {{ metadata.file_type }}</p>{% endif %}
        {% if metadata.md5 %}<p><strong>MD5:</strong> {{ metadata.md5 }}</p>{% endif %}
        {% if metadata.sha1 %}<p><strong>SHA1:</strong> {{ metadata.sha1 }}</p>{% endif %}
        {% if metadata.sha256 %}<p><strong>SHA256:</strong> {{ metadata.sha256 }}</p>{% endif %}

        {% if metadata.zone_identifier and metadata.zone_identifier.ZoneId %}
        <h3>Download Source (Zone.Identifier)</h3>
        <p><strong>Zone ID:</strong> {{ metadata.zone_identifier.ZoneId }}</p>
        {% if metadata.zone_identifier.HostUrl %}<p><strong>Download URL:</strong> {{ metadata.zone_identifier.HostUrl }}</p>{% endif %}
        {% if metadata.zone_identifier.ReferrerUrl %}<p><strong>Referrer:</strong> {{ metadata.zone_identifier.ReferrerUrl }}</p>{% endif %}
        {% endif %}

        {% if metadata.pe_metadata %}
        <h3>PE File Information</h3>
        {% if metadata.pe_metadata.company_name %}<p><strong>Company:</strong> {{ metadata.pe_metadata.company_name }}</p>{% endif %}
        {% if metadata.pe_metadata.product_name %}<p><strong>Product:</strong> {{ metadata.pe_metadata.product_name }}</p>{% endif %}
        {% if metadata.pe_metadata.file_version %}<p><strong>Version:</strong> {{ metadata.pe_metadata.file_version }}</p>{% endif %}
        {% if metadata.pe_metadata.original_filename %}<p><strong>Original Name:</strong> {{ metadata.pe_metadata.original_filename }}</p>{% endif %}
        {% endif %}
    </div>
    {% endif %}

    {% if executive_summary %}
    <h2>Executive Summary</h2>
    <p>{{ executive_summary.summary }}</p>
    <p><strong>Threat Level:</strong> {{ executive_summary.threat_level }}</p>
    {% endif %}

    {% if technical_findings %}
    <h2>Technical Findings</h2>
    {% for finding in technical_findings %}
    <div class="finding">
        <h3>{{ finding.title }}</h3>
        <p><strong>Category:</strong> {{ finding.category }}</p>
        <p><strong>Severity:</strong> <span class="severity-{{ finding.severity|lower }}">{{ finding.severity }}</span></p>
        <p>{{ finding.description }}</p>
    </div>
    {% endfor %}
    {% endif %}

    {% if evidence_list %}
    <h2>Evidence Inventory</h2>
    <table>
        <thead>
            <tr>
                <th>File Name</th>
                <th>Hash</th>
                <th>Size</th>
                <th>Collected</th>
            </tr>
        </thead>
        <tbody>
        {% for item in evidence_list %}
            <tr>
                <td>{{ item.file_name }}</td>
                <td>{{ item.file_hash[:32] }}...</td>
                <td>{{ item.file_size }}</td>
                <td>{{ item.collected_date }}</td>
            </tr>
        {% endfor %}
        </tbody>
    </table>
    {% endif %}

    {% if iocs %}
    <h2>Indicators of Compromise</h2>
    <table>
        <thead>
            <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Confidence</th>
            </tr>
        </thead>
        <tbody>
        {% for ioc in iocs %}
            <tr>
                <td>{{ ioc.type }}</td>
                <td>{{ ioc.value }}</td>
                <td>{{ ioc.confidence }}</td>
            </tr>
        {% endfor %}
        </tbody>
    </table>
    {% endif %}

    {% if hybrid_attack_path %}
    <h2>Hybrid Attack Path Reconstruction</h2>
    {% if hybrid_attack_path.status == 'completed' and hybrid_attack_path.attack_path %}
    <p><strong>Nodes:</strong> {{ hybrid_attack_path.attack_path.nodes|length }} |
       <strong>Edges:</strong> {{ hybrid_attack_path.attack_path.edges|length }}</p>
    <p><strong>Timeline:</strong> {{ hybrid_attack_path.attack_path.start_time or 'Unknown' }} ?
       {{ hybrid_attack_path.attack_path.end_time or 'Unknown' }}</p>
    <h3>Key Steps</h3>
    <ul>
        {% for step in hybrid_attack_path.attack_path.description[:10] %}
        <li>{{ step }}</li>
        {% endfor %}
        {% if hybrid_attack_path.attack_path.description|length > 10 %}
        <li>... and {{ hybrid_attack_path.attack_path.description|length - 10 }} more steps</li>
        {% endif %}
    </ul>
    {% else %}
    <p><em>Status:</em> {{ hybrid_attack_path.status|capitalize }}
       {% if hybrid_attack_path.reason %}- {{ hybrid_attack_path.reason }}{% endif %}
       {% if hybrid_attack_path.error %}- {{ hybrid_attack_path.error }}{% endif %}</p>
    {% endif %}
    {% endif %}

    {% if hex_dump and hex_dump.hex_dump %}
    <h2>Hex Dump (First {{ hex_dump.bytes_dumped }} Bytes)</h2>
    <p><strong>Bytes Dumped:</strong> {{ hex_dump.bytes_dumped }} / {{ hex_dump.total_file_size }}</p>

    {% if hex_dump.analysis %}
    <h3>Analysis Summary</h3>
    <ul>
        {% if hex_dump.analysis.file_signature %}<li><strong>File Signature:</strong> {{ hex_dump.analysis.file_signature }}</li>{% endif %}
        {% if hex_dump.analysis.file_type_detected %}<li><strong>Detected Type:</strong> {{ hex_dump.analysis.file_type_detected }}</li>{% endif %}
        {% if hex_dump.analysis.entropy_analysis %}<li><strong>Entropy:</strong> {{ hex_dump.analysis.entropy_analysis }}</li>{% endif %}
    </ul>

    {% if hex_dump.analysis.suspicious_strings %}
    <h4>Suspicious Strings</h4>
    <ul>
        {% for s in hex_dump.analysis.suspicious_strings[:10] %}
        <li>{{ s }}</li>
        {% endfor %}
        {% if hex_dump.analysis.suspicious_strings|length > 10 %}
        <li>... and {{ hex_dump.analysis.suspicious_strings|length - 10 }} more</li>
        {% endif %}
    </ul>
    {% endif %}

    {% if hex_dump.analysis.embedded_urls %}
    <h4>Embedded URLs</h4>
    <ul>
        {% for url in hex_dump.analysis.embedded_urls[:10] %}
        <li>{{ url }}</li>
        {% endfor %}
        {% if hex_dump.analysis.embedded_urls|length > 10 %}
        <li>... and {{ hex_dump.analysis.embedded_urls|length - 10 }} more URLs</li>
        {% endif %}
    </ul>
    {% endif %}

    {% if hex_dump.analysis.embedded_ips %}
    <h4>Embedded IPs</h4>
    <ul>
        {% for ip in hex_dump.analysis.embedded_ips[:10] %}
        <li>{{ ip }}</li>
        {% endfor %}
        {% if hex_dump.analysis.embedded_ips|length > 10 %}
        <li>... and {{ hex_dump.analysis.embedded_ips|length - 10 }} more IPs</li>
        {% endif %}
    </ul>
    {% endif %}

    {% if hex_dump.analysis.suspicious_patterns %}
    <h4>Suspicious Patterns</h4>
    <ul>
        {% for pattern in hex_dump.analysis.suspicious_patterns %}
        <li>{{ pattern }}</li>
        {% endfor %}
    </ul>
    {% endif %}

    {% if hex_dump.analysis.suspicious_commands %}
    <h4>Suspicious Commands</h4>
    <ul>
        {% for cmd in hex_dump.analysis.suspicious_commands[:10] %}
        <li>{{ cmd }}</li>
        {% endfor %}
        {% if hex_dump.analysis.suspicious_commands|length > 10 %}
        <li>... and {{ hex_dump.analysis.suspicious_commands|length - 10 }} more commands</li>
        {% endif %}
    </ul>
    {% endif %}

    {% if hex_dump.analysis.decoded_strings %}
    <h4>Decoded Base64 Payloads</h4>
    <ul>
        {% for entry in hex_dump.analysis.decoded_strings[:5] %}
        <li><strong>Encoded:</strong> {{ entry.encoded }}<br/><strong>Decoded:</strong> {{ entry.decoded }}</li>
        {% endfor %}
        {% if hex_dump.analysis.decoded_strings|length > 5 %}
        <li>... and {{ hex_dump.analysis.decoded_strings|length - 5 }} more decoded snippets</li>
        {% endif %}
    </ul>
    {% endif %}

    {% if hex_dump.analysis.malicious_code_lines %}
    <h4>Malicious Code Indicators</h4>
    <table>
        <thead>
            <tr>
                <th>Offset</th>
                <th>Pattern</th>
                <th>Description</th>
                <th>ASCII</th>
            </tr>
        </thead>
        <tbody>
        {% for line in hex_dump.analysis.malicious_code_lines[:10] %}
            <tr>
                <td>{{ line.offset }}</td>
                <td>{{ line.pattern }}</td>
                <td>{{ line.description }}</td>
                <td>{{ line.ascii }}</td>
            </tr>
        {% endfor %}
        </tbody>
    </table>
    {% endif %}

    {% if hex_dump.analysis.disassembly.instructions %}
    <h4>Disassembly Preview ({{ hex_dump.analysis.disassembly.architecture }})</h4>
    <table>
        <thead>
            <tr>
                <th>Offset</th>
                <th>Bytes</th>
                <th>Instruction</th>
            </tr>
        </thead>
        <tbody>
        {% for insn in hex_dump.analysis.disassembly.instructions[:15] %}
            <tr>
                <td>{{ insn.offset }}</td>
                <td>{{ insn.bytes }}</td>
                <td>{{ insn.mnemonic }} {{ insn.operands }}</td>
            </tr>
        {% endfor %}
        </tbody>
    </table>
    {% elif hex_dump.analysis.disassembly.error == 'capstone_not_installed' %}
    <p><em>Disassembly preview unavailable (install capstone to enable).</em></p>
    {% endif %}
    {% endif %}

    <pre>{{ hex_dump.hex_dump }}</pre>
    {% endif %}

    <footer style="margin-top: 50px; padding-top: 20px; border-top: 1px solid #ccc; text-align: center; color: #777;">
        <p>Generated by ZIWIZ Forensic Framework - {{ case_info.report_date }}</p>
    </footer>
</body>
</html>
"""


def main():
    """Example usage"""
    print("ZIWIZ Phase 4 - Report Generator\n")

    # Create report generator
    generator = ReportGenerator()

    # Set case information
    generator.set_case_info(
        case_number="CASE-2024-001",
        case_name="Ransomware Investigation",
        examiner="John Doe",
        organization="ZIWIZ Forensics Lab",
        description="Investigation of ransomware attack on corporate network"
    )

    # Set executive summary
    generator.set_executive_summary(
        summary="A sophisticated ransomware attack was detected on November 1, 2024. "
                "The malware encrypted critical files and demanded payment in cryptocurrency. "
                "Forensic analysis identified the attack vector and IOCs.",
        key_findings=[
            "Ransomware deployed via phishing email",
            "Malware exfiltrated data before encryption",
            "C2 communication detected to known malicious IP",
            "Backup systems were also targeted"
        ],
        threat_level="HIGH",
        incident_type="Ransomware"
    )

    # Add technical findings
    generator.add_technical_finding(
        category="Malware Analysis",
        title="Ransomware Executable Identified",
        description="Malicious executable 'malware.exe' found in Downloads folder. "
                   "SHA-256 hash matches known ransomware variant.",
        severity="HIGH",
        evidence=["malware.exe", "README_DECRYPT.txt"]
    )

    generator.add_technical_finding(
        category="Network Analysis",
        title="Command and Control Communication",
        description="Network logs show communication to IP 192.168.1.100 on port 8080. "
                   "This IP is associated with ransomware C2 infrastructure.",
        severity="HIGH"
    )

    # Add evidence
    generator.add_evidence_item(
        file_name="malware.exe",
        file_hash="a" * 64,
        file_size=45234,
        collected_date="2024-11-01 12:15:00 UTC",
        description="Ransomware executable",
        category="Malware"
    )

    # Add timeline events
    generator.add_timeline_event(
        timestamp="2024-11-01 12:15:00 UTC",
        event_type="File Created",
        description="malware.exe created in Downloads folder",
        source="MFT Timeline"
    )

    # Add IOCs
    generator.add_ioc(
        ioc_type="File Hash",
        value="a" * 64,
        description="Ransomware executable SHA-256",
        confidence="HIGH"
    )

    generator.add_ioc(
        ioc_type="IP Address",
        value="192.168.1.100",
        description="C2 server IP",
        confidence="MEDIUM"
    )

    # Add MITRE techniques
    generator.add_mitre_technique(
        technique_id="T1486",
        technique_name="Data Encrypted for Impact",
        tactic="Impact",
        description="Ransomware encrypted files"
    )

    # Add recommendations
    generator.add_recommendation(
        category="Security Controls",
        title="Implement Email Security Gateway",
        description="Deploy advanced email security solution to detect phishing attempts",
        priority="HIGH"
    )

    # Generate reports
    output_dir = Path(__file__).parent.parent / 'output'
    output_dir.mkdir(parents=True, exist_ok=True)

    print("\n[*] Generating reports...")

    # HTML report
    generator.generate_html_report(
        str(output_dir / 'technical_report.html'),
        report_type=ReportGenerator.REPORT_TECHNICAL
    )

    # PDF report
    generator.generate_pdf_report(
        str(output_dir / 'technical_report.pdf'),
        report_type=ReportGenerator.REPORT_TECHNICAL
    )

    # Markdown report
    generator.generate_markdown_report(
        str(output_dir / 'technical_report.md'),
        report_type=ReportGenerator.REPORT_TECHNICAL
    )

    # JSON export
    generator.export_to_json(
        str(output_dir / 'report_data.json')
    )

    print("\n[+] All reports generated successfully!")


if __name__ == '__main__':
    main()


