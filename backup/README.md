# Archived tools

Five unchanged files from main at 863d4b7 were removed from active discovery on 13 December 2026. The archive is excluded from Vercel deployment. The test in tests/test_archive.py checks the original Git blob IDs without running these files.

The active CLI sweep now covers 70 entry points. The former JWT end-to-end step and the Phantom regression that depended on the archived generator are no longer run. Archive integrity does not establish functional coverage. The original versions of those checks remain in Git history.
