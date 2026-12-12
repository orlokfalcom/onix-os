"""Seguranca: politica central de permissoes, auditoria encadeada e ponte nativa poliglota."""

from onixos.security.audit import AuditLog
from onixos.security.native_bridge import NativeBridge, get_native_bridge
from onixos.security.permissions import PermissionPolicy

__all__ = ["AuditLog", "NativeBridge", "PermissionPolicy", "get_native_bridge"]
