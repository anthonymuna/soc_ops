from rest_framework.permissions import BasePermission

SENIOR_RANKS = {"MAJ", "LT COL", "COL", "BRIG", "MAJ GEN", "LT GEN", "GEN"}


class IsExecutiveOrManager(BasePermission):
    """
    Allows access to command-level dashboards for Executive users, senior ranks,
    and superusers.
    """

    def has_permission(self, request, view):
        user = request.user
        rank = (getattr(user, "rank", "") or "").upper().strip()
        role = getattr(user, "role", "")
        return (
            bool(user and user.is_authenticated)
            and (role == "Executive" or rank in SENIOR_RANKS or user.is_superuser)
        )
