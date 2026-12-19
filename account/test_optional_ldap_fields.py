from unittest.mock import Mock

import ldap
import pytest
from django.urls import reverse

from account import cbase_members


@pytest.fixture
def directory(client, django_user_model, monkeypatch):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    monkeypatch.setattr(cbase_members, 'get_ldap_password', lambda request: 'test')
    session = Mock()
    monkeypatch.setattr(ldap, 'initialize', lambda url: session)
    return session


@pytest.mark.django_db
@pytest.mark.parametrize('field, attribute, value', [
    ('preferred_email', 'preferredEmail', b'alice@example.org'),
    ('rfid', 'rfid', b'123456'),
])
def test_clear_optional_field_twice(client, directory, settings,
                                    field, attribute, value):
    dn = 'uid=alice,' + settings.CBASE_BASE_DN
    directory.search_s.side_effect = [
        [(dn, {'uid': [b'alice'], attribute: [value]})],
        [(dn, {'uid': [b'alice']})],
    ]

    for _ in range(2):
        response = client.post(reverse(field), {field: ''})

        assert response.status_code == 200
        assert response.context['message']
        assert not response.context['form'][field].value()
        directory.modify_s.assert_called_once_with(
            dn, [(ldap.MOD_DELETE, attribute, [])])


@pytest.mark.django_db
def test_register_rfid(client, directory, settings):
    dn = 'uid=alice,' + settings.CBASE_BASE_DN
    directory.search_s.return_value = [(dn, {'uid': [b'alice']})]

    response = client.post(reverse('rfid'), {'rfid': '123456'})

    assert response.context['form']['rfid'].value() == '123456'
    directory.modify_s.assert_called_once_with(
        dn, [(ldap.MOD_ADD, 'rfid', [b'123456'])])
