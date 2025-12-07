#!/usr/bin/env python3
"""
Phase 2: EXIF Metadata Extractor
Extract EXIF metadata from images and other files
Supports GPS coordinates, camera info, timestamps
"""

import os
import sys
import json
import argparse
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class EXIFExtractor:
    """EXIF Metadata Extraction Class"""

    def __init__(self, config_path: str = "../config.json"):
        """Initialize EXIF extractor"""
        self.config = self.load_config(config_path)

    def load_config(self, config_path: str) -> dict:
        """Load configuration"""
        try:
            with open(config_path, 'r') as f:
                return json.load(f)['phase2_config']
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            return {}

    def extract_exif_with_pil(self, file_path: str) -> Dict[str, any]:
        """Extract EXIF using PIL/Pillow"""
        result = {
            'tool': 'pillow',
            'status': 'pending',
            'metadata': {}
        }

        try:
            from PIL import Image
            from PIL.ExifTags import TAGS, GPSTAGS

            image = Image.open(file_path)
            exif_data = image._getexif()

            if not exif_data:
                result['status'] = 'no_exif'
                return result

            metadata = {}
            for tag_id, value in exif_data.items():
                tag_name = TAGS.get(tag_id, tag_id)

                # Handle GPS info specially
                if tag_name == "GPSInfo":
                    gps_data = {}
                    for gps_tag in value:
                        gps_tag_name = GPSTAGS.get(gps_tag, gps_tag)
                        gps_data[gps_tag_name] = value[gps_tag]
                    metadata['GPSInfo'] = gps_data
                else:
                    # Convert to string for JSON serialization
                    try:
                        if isinstance(value, bytes):
                            value = value.decode('utf-8', errors='ignore')
                        metadata[tag_name] = value
                    except:
                        metadata[tag_name] = str(value)

            result['metadata'] = metadata
            result['status'] = 'success'

            # Extract key information
            result['key_info'] = {
                'camera_make': metadata.get('Make'),
                'camera_model': metadata.get('Model'),
                'datetime': metadata.get('DateTime'),
                'software': metadata.get('Software'),
                'orientation': metadata.get('Orientation')
            }

            # Parse GPS coordinates if available
            if 'GPSInfo' in metadata:
                result['gps_coordinates'] = self.parse_gps_coordinates(metadata['GPSInfo'])

        except ImportError:
            logger.error("Pillow not installed. Install with: pip install Pillow")
            result['status'] = 'error'
            result['error'] = 'Pillow not installed'
        except Exception as e:
            logger.error(f"EXIF extraction failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def parse_gps_coordinates(self, gps_info: dict) -> Dict[str, any]:
        """Parse GPS coordinates from EXIF GPS info"""
        try:
            lat = gps_info.get('GPSLatitude')
            lat_ref = gps_info.get('GPSLatitudeRef')
            lon = gps_info.get('GPSLongitude')
            lon_ref = gps_info.get('GPSLongitudeRef')

            if not all([lat, lat_ref, lon, lon_ref]):
                return {}

            # Convert to decimal degrees
            def to_decimal(coords):
                if isinstance(coords, (list, tuple)) and len(coords) == 3:
                    d, m, s = coords
                    return float(d) + float(m) / 60 + float(s) / 3600
                return None

            lat_decimal = to_decimal(lat)
            lon_decimal = to_decimal(lon)

            if lat_decimal and lon_decimal:
                if lat_ref == 'S':
                    lat_decimal = -lat_decimal
                if lon_ref == 'W':
                    lon_decimal = -lon_decimal

                return {
                    'latitude': lat_decimal,
                    'longitude': lon_decimal,
                    'latitude_ref': lat_ref,
                    'longitude_ref': lon_ref,
                    'google_maps_url': f"https://www.google.com/maps?q={lat_decimal},{lon_decimal}"
                }

        except Exception as e:
            logger.debug(f"GPS parsing error: {e}")

        return {}

    def extract_exif_with_exiftool(self, file_path: str) -> Dict[str, any]:
        """Extract EXIF using ExifTool (if available)"""
        result = {
            'tool': 'exiftool',
            'status': 'pending',
            'metadata': {}
        }

        if not self.config.get('exiftool', {}).get('enabled', False):
            result['status'] = 'disabled'
            return result

        try:
            import subprocess

            # Run exiftool
            cmd = ['exiftool', '-json', file_path]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if process.returncode == 0:
                output = json.loads(process.stdout)
                if output:
                    result['metadata'] = output[0]
                    result['status'] = 'success'
            else:
                result['status'] = 'error'
                result['error'] = process.stderr

        except FileNotFoundError:
            result['status'] = 'not_installed'
            logger.warning("ExifTool not found")
        except Exception as e:
            logger.error(f"ExifTool extraction failed: {e}")
            result['status'] = 'error'
            result['error'] = str(e)

        return result

    def extract_metadata(self, file_path: str) -> Dict[str, any]:
        """Extract all metadata from file"""
        results = {
            'file_path': file_path,
            'file_name': os.path.basename(file_path),
            'file_size': os.path.getsize(file_path),
            'extraction_timestamp': datetime.now().isoformat(),
            'methods': {}
        }

        # Try PIL/Pillow first
        results['methods']['pillow'] = self.extract_exif_with_pil(file_path)

        # Try ExifTool if enabled
        results['methods']['exiftool'] = self.extract_exif_with_exiftool(file_path)

        # Determine best result
        if results['methods']['exiftool']['status'] == 'success':
            results['preferred_method'] = 'exiftool'
            results['metadata'] = results['methods']['exiftool']['metadata']
        elif results['methods']['pillow']['status'] == 'success':
            results['preferred_method'] = 'pillow'
            results['metadata'] = results['methods']['pillow']['metadata']
        else:
            results['preferred_method'] = None
            results['metadata'] = {}

        return results

    def batch_extract(self, directory: str, recursive: bool = False) -> List[Dict]:
        """Extract EXIF from multiple files"""
        results = []

        image_extensions = ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.tif']

        if recursive:
            files = Path(directory).rglob('*')
        else:
            files = Path(directory).glob('*')

        for file_path in files:
            if file_path.is_file() and file_path.suffix.lower() in image_extensions:
                logger.info(f"Processing: {file_path}")
                result = self.extract_metadata(str(file_path))
                results.append(result)

        return results


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='EXIF Metadata Extractor')
    parser.add_argument('--file', help='File to extract EXIF from')
    parser.add_argument('--directory', help='Directory to scan')
    parser.add_argument('--recursive', action='store_true', help='Recursive scan')
    parser.add_argument('--config', default='../config.json', help='Config file')
    parser.add_argument('--output', help='Output file (JSON)')
    parser.add_argument('--verbose', action='store_true', help='Verbose output')

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if not args.file and not args.directory:
        parser.error("Either --file or --directory must be specified")

    # Initialize extractor
    extractor = EXIFExtractor(args.config)

    # Extract metadata
    if args.file:
        results = extractor.extract_metadata(args.file)
    else:
        results = extractor.batch_extract(args.directory, args.recursive)

    # Output results
    output = json.dumps(results, indent=2)
    print(output)

    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        logger.info(f"Results saved to: {args.output}")


if __name__ == '__main__':
    main()
