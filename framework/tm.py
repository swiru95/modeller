"""Entry point: python framework/tm.py run reviews/reference-aws"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from modeller.cli import main  # noqa: E402

sys.exit(main())
