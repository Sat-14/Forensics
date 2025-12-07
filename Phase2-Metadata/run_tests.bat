@echo off
REM Phase 2 - Test Runner Script
REM Run all Phase 2 tests and generate reports

echo ================================================================================
echo PHASE 2 METADATA EXTRACTION - TEST SUITE
echo ================================================================================
echo.

REM Verify setup
echo [1/5] Verifying setup...
python setup.py --verify
if %ERRORLEVEL% NEQ 0 (
    echo Warning: Some components not installed
    echo.
)

REM Test zone_identifier.py
echo.
echo [2/5] Testing Zone.Identifier parser...
python scripts/zone_identifier.py --directory test_samples --recursive --assess-risk --output test_samples/zone_test_results.json
if %ERRORLEVEL% EQU 0 (
    echo [+] Zone.Identifier test PASSED
) else (
    echo [!] Zone.Identifier test FAILED
)

REM Test browser_forensics.py
echo.
echo [3/5] Testing Browser Forensics...
python scripts/browser_forensics.py --profile "test_samples/mock_chrome_profile" --assess-risk --format json --output test_samples/browser_test_results.json 2>nul
if %ERRORLEVEL% EQU 0 (
    echo [+] Browser Forensics test PASSED
) else (
    echo [!] Browser Forensics test FAILED
)

REM Test metadata_extractor.py (single file)
echo.
echo [4/5] Testing Metadata Extractor (single file)...
python scripts/metadata_extractor.py --file test_samples/sample_test.exe --assess-risk --format text > nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [+] Metadata Extractor (single) test PASSED
) else (
    echo [!] Metadata Extractor (single) test FAILED
)

REM Test metadata_extractor.py (directory)
echo.
echo [5/5] Testing Metadata Extractor (directory with timeline)...
python scripts/metadata_extractor.py --directory test_samples --recursive --extensions .exe .txt .ps1 --assess-risk --timeline --output test_samples/metadata_test_results.json 2>nul
if %ERRORLEVEL% EQU 0 (
    echo [+] Metadata Extractor (directory) test PASSED
) else (
    echo [!] Metadata Extractor (directory) test FAILED
)

echo.
echo ================================================================================
echo TEST SUITE COMPLETE
echo ================================================================================
echo.
echo Results saved to:
echo   - test_samples/zone_test_results.json
echo   - test_samples/browser_test_results.json
echo   - test_samples/metadata_test_results.json
echo.
echo For detailed test results, see TEST_RESULTS.md
echo.
pause
