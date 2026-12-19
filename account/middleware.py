from django.contrib.auth import logout
from django.contrib.auth.views import redirect_to_login
from django.utils.deprecation import MiddlewareMixin

from account.password_encryption import LDAPSessionExpired


class MemberSessionMiddleware(MiddlewareMixin):
    def process_exception(self, request, exception):
        if not isinstance(exception, LDAPSessionExpired):
            return None

        logout(request)
        # Return to the form without forwarding submitted values.
        response = redirect_to_login(request.path)
        response.delete_cookie('sessionkey')
        return response
