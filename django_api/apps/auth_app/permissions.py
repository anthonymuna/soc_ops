from rest_framework.permissions import BasePermission


class IsExecutiveOrManager(BasePermission):
    """
    Allows access to command-level dashboards for Executive users and superusers.
    """

    def has_permission(self, request, view):
        return (
            bool(request.user and request.user.is_authenticated)
            and (request.user.role == "Executive" or request.user.is_superuser)
        )
