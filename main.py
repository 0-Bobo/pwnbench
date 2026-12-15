#!/usr/bin/env python3

import os
import sys

_pkg_dir = os.path.dirname(os.path.abspath(__file__))
if _pkg_dir not in sys.path:
    sys.path.insert(0, _pkg_dir)

from triage_web.server import main

if __name__ == "__main__":
    main()
