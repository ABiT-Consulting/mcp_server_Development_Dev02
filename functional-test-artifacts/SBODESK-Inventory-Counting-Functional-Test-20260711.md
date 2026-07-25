# SBODESK Inventory Counting Functional Test Report

Date: 2026-07-11
Environment: DEV-02 / demo.sbodesk.com

## Runtime verification

- Authenticated route reached: `/dashboard/inventory-counting`
- Login automation: PASS
- Route navigation: PASS
- React mount: FAIL
- Current visible state: SBODESK / SYNC / TO SD / Loading

## Defect

ID: FE-BOOT-001
Severity: Critical

Steps:
1. Open demo.sbodesk.com.
2. Authenticate.
3. Navigate to Inventory Counting.
4. Observe boot loader remains visible.

Expected:
Inventory Counting UI renders.

Actual:
Route changes but frontend remains on loading screen.

Evidence:
- selenium-artifacts/inventory-url.txt
- selenium-artifacts/inventory-body.txt
- selenium-artifacts/inventory.png

## Functional cases

Blocked before execution because Inventory Counting UI did not mount.

Blocked cases:
- Warehouse selection
- Batch list verification
- Serial handling
- Quantity edits
- Variance calculation
- Draft/reopen
- Cancellation
- Duplicate scan validation
- Invalid quantity validation

## Fixes attempted

Applied frontend startup fail-open change in src/main.tsx:
- Added bounded preboot timeout
- Added renderAppOnce guard
- Preserved rejection handling

Build:
PASS

Inventory unit tests:
PASS (82 tests)

## Release recommendation

NO GO until runtime boot issue is resolved and warehouse functional scenarios are completed.
