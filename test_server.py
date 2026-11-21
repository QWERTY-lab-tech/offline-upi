"""Compatibility entry point for the signed sync regression suite."""
from test_secure_sync import SyncTests  # noqa: F401

if __name__ == "__main__":
    import unittest
    unittest.main()
