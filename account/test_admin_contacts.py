from unittest.mock import Mock, call

import ldap
from django.urls import reverse


def test_password_contacts_follow_configured_group(client, settings, monkeypatch):
    group = 'cn=ldap_admins,ou=groups,dc=example,dc=org'
    settings.AUTH_LDAP_USER_FLAGS_BY_GROUP = {'is_ldap_admin': group}
    session = Mock()
    monkeypatch.setattr(ldap, 'initialize', lambda url: session)
    session.search_s.side_effect = [
        [(group, {'member': [b'uid=alice,ou=crew,dc=example,dc=org']})],
        [(group, {'member': [
            b'invalid',
            b'cn=other-group,ou=groups,dc=example,dc=org',
            b'UID=bob\\,jr,ou=crew,dc=example,dc=org',
        ]})],
    ]

    url = reverse('landingpage')
    assert b'<li>alice</li>' in client.get(url).content
    page = client.get(url).content
    assert b'<li>bob,jr</li>' in page
    assert b'alice' not in page
    assert b'other-group' not in page
    assert session.search_s.call_args_list == [
        call(group, ldap.SCOPE_BASE, attrlist=['member']),
    ] * 2
    assert session.unbind_s.call_count == 2


def test_login_remains_available_when_directory_is_down(client, monkeypatch):
    session = Mock()
    monkeypatch.setattr(ldap, 'initialize', lambda url: session)
    session.search_s.side_effect = ldap.SERVER_DOWN

    response = client.get(reverse('landingpage'))

    assert response.status_code == 200
    assert b'name="password"' in response.content
    assert response.context['admins'] == []
    session.unbind_s.assert_called_once_with()
