from __future__ import annotations


class Php2SFScanError(Exception):
    pass


class ScopeError(Php2SFScanError):
    pass


class AuthorizationError(Php2SFScanError):
    pass


class ScanCancelled(Php2SFScanError):
    pass


class RequestBudgetExceeded(Php2SFScanError):
    pass


class ResponseTooLarge(Php2SFScanError):
    pass
