#!/usr/bin/env python3
"""config.example.py — Copy this to config.py and fill in your values.

This file is NOT committed to git.  config.py is gitignored.
"""

import os

SUPABASE_URL: str = os.environ.get("SUPABASE_URL", "https://your-project.supabase.co")
SUPABASE_ANON_KEY: str = os.environ.get("SUPABASE_ANON_KEY", "your-anon-key-here")

APP_NAME: str = "OmniCore"
APP_VERSION: str = "1.0.0"

ENABLE_AUTO_UPDATE: bool = os.environ.get("OMNICORE_AUTO_UPDATE", "1") == "1"
ENABLE_LICENSE_CHECK: bool = os.environ.get("OMNICORE_LICENSE_CHECK", "1") == "1"
