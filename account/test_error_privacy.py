import logging
from unittest.mock import Mock

import ldap
from django.urls import reverse

from account import cbase_members, views


def test_member_lookup_does_not_log_private_data(rf, monkeypatch, caplog):
    request = rf.get('/')
    request.user = Mock(username='alice')
    request.session = {'private': 'session-secret'}
    request.COOKIES = {'sessionkey': 'cookie-secret'}
    monkeypatch.setattr(cbase_members, 'get_ldap_password', lambda request: 'test')
    session = Mock()
    session.search_s.return_value = [('uid=alice', {'mail': [b'private@example.org']})]
    monkeypatch.setattr(ldap, 'initialize', lambda url: session)

    with caplog.at_level(logging.INFO):
        member = cbase_members.retrieve_member(request)

    assert member.get('mail') == 'private@example.org'
    assert 'session-secret' not in caplog.text
    assert 'cookie-secret' not in caplog.text
    assert 'private@example.org' not in caplog.text


def test_server_error_page_omits_exception_details(client, monkeypatch, settings):
    settings.DEBUG = False
    monkeypatch.setattr(views, 'LoginForm',
                        Mock(side_effect=RuntimeError('private details')))
    client.raise_request_exception = False

    response = client.get(reverse('landingpage'))

    assert response.status_code == 500
    assert b'500' in response.content
    assert b'private details' not in response.content
