# ExifTool Installation Guide

ExifTool is required for EXIF metadata extraction from images.

## Windows Installation

### Option 1: Direct Download (Recommended)
1. Visit: https://exiftool.org/
2. Download **Windows Executable**: `exiftool-13.09.zip` (or latest version)
3. Extract to: `C:\Users\pulak\Desktop\Cyber\Phase2-Metadata\tools\exiftool\`
4. Rename `exiftool(-k).exe` to `exiftool.exe`

### Option 2: Add to PATH
1. After extracting, add to system PATH:
   ```
   C:\Users\pulak\Desktop\Cyber\Phase2-Metadata\tools\exiftool
   ```
2. Verify installation:
   ```bash
   exiftool -ver
   ```

## Linux Installation

```bash
sudo apt-get update
sudo apt-get install libimage-exiftool-perl
```

## macOS Installation

```bash
brew install exiftool
```

## Verification

Run the setup verification:
```bash
cd C:\Users\pulak\Desktop\Cyber\Phase2-Metadata
python setup.py --verify
```

You should see:
```
[+] ExifTool found: version X.XX
```

## Without ExifTool

Phase 2 will still work without ExifTool, but EXIF metadata extraction from images will be skipped. All other functionality (PE analysis, Zone.Identifier, Browser Forensics) works independently.
