from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'src/looks'), str(ROOT / 'src/looks/tests')]

# Existing GUI tests assert the Simplified Chinese interface text; pin the
# default so they behave the same on English-locale machines. test_i18n.py
# clears this to exercise detection and switching.
import os
os.environ.setdefault('A7C2_LANGUAGE', 'zh-CN')
