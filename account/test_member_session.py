from unittest.mock import Mock

import ldap
import pytest
from django.urls import reverse

from account.password_encryption import ENCRYPTED_LDAP_PASSWORD, encrypt_ldap_password


@pytest.fixture
def signed_in(client, django_user_model):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    message, key = encrypt_ldap_password('example')
    session = client.session
    session[ENCRYPTED_LDAP_PASSWORD] = message
    session.save()
    client.cookies['sessionkey'] = key
    return client


@pytest.mark.django_db
@pytest.mark.parametrize('missing', ['cookie', 'session', 'malformed'])
def test_incomplete_session_returns_to_login(signed_in, monkeypatch, missing):
    if missing == 'cookie':
        del signed_in.cookies['sessionkey']
    elif missing == 'session':
        session = signed_in.session
        del session[ENCRYPTED_LDAP_PASSWORD]
        session.save()
    else:
        signed_in.cookies['sessionkey'] = 'malformed'
    initialize = Mock()
    monkeypatch.setattr(ldap, 'initialize', initialize)

    url = reverse('preferred_email')
    response = signed_in.post(url, {'preferred_email': 'alice@example.org'})

    assert response.status_code == 302
    assert response.url == reverse('cbase_auth_login') + '?next=' + url
    assert response.cookies['sessionkey']['max-age'] == 0
    assert '_auth_user_id' not in signed_in.session
    assert signed_in.get(response.url).status_code == 200
    initialize.assert_not_called()


@pytest.mark.django_db
def test_missing_cookie_on_member_status_skips_api(signed_in, monkeypatch):
    del signed_in.cookies['sessionkey']
    api = Mock()
    monkeypatch.setattr('account.views.cteward_get', api)

    response = signed_in.get(reverse('memberstatus'))

    assert response.status_code == 302
    assert response.url == reverse('cbase_auth_login') + '?next=' + reverse('memberstatus')
    api.assert_not_called()


@pytest.mark.django_db
def test_valid_member_session_is_preserved(signed_in, monkeypatch):
    directory = Mock()
    directory.search_s.return_value = [('uid=alice', {'uid': [b'alice']})]
    monkeypatch.setattr(ldap, 'initialize', lambda url: directory)

    response = signed_in.get(reverse('preferred_email'))

    assert response.status_code == 200
    assert '_auth_user_id' in signed_in.session
    directory.simple_bind_s.assert_called_once()
