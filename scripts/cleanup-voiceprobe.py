#!/usr/bin/env python3
"""Maintenance locale Voice Probe : inventaire par defaut, application explicite."""
import sys
sys.dont_write_bytecode = True
from storage_maintenance import main

if __name__ == '__main__':
    raise SystemExit(main())
