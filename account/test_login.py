from unittest.mock import Mock

import pytest
from django.urls import reverse

from account import forms
from account.password_encryption import ENCRYPTED_LDAP_PASSWORD


@pytest.mark.django_db
def test_login_authenticates_once(client, django_user_model, monkeypatch):
    user = django_user_model.objects.create_user(username='alice')
    user.backend = 'django.contrib.auth.backends.ModelBackend'
    authenticate = Mock(return_value=user)
    monkeypatch.setattr(forms, 'authenticate', authenticate)

    response = client.post(reverse('cbase_auth_login') + '?next=/account/',
                           {'username': 'Alice', 'password': 'test'})

    assert response.status_code == 302
    assert response.url == '/account/'
    authenticate.assert_called_once()
    assert authenticate.call_args.kwargs['username'] == 'alice'
    assert client.session['_auth_user_id'] == str(user.pk)
    assert ENCRYPTED_LDAP_PASSWORD in client.session
    assert 'sessionkey' in response.cookies


@pytest.mark.parametrize('data', [
    {'username': 'alice'},
    {'password': 'test'},
    {},
])
def test_incomplete_login_skips_authentication(client, monkeypatch, data):
    authenticate = Mock(return_value=None)
    monkeypatch.setattr(forms, 'authenticate', authenticate)

    response = client.post(reverse('cbase_auth_login'), data)

    assert response.status_code == 200
    assert response.context['form'].errors
    authenticate.assert_not_called()


@pytest.mark.django_db
def test_logout_without_ldap_session(client, django_user_model):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')

    response = client.get(reverse('auth_logout'), {'next': 'https://other.example/'})

    assert response.status_code == 302
    assert response.url == '/'
    assert '_auth_user_id' not in client.session
    assert response.cookies['sessionkey']['max-age'] == 0


@pytest.mark.parametrize('result', [None, Mock(is_active=False)])
def test_invalid_or_inactive_login(client, monkeypatch, result):
    monkeypatch.setattr(forms, 'authenticate', Mock(return_value=result))
    response = client.post(reverse('cbase_auth_login'),
                           {'username': 'alice', 'password': 'test'})

    assert response.status_code == 200
    assert response.context['form'].non_field_errors()
    assert 'sessionkey' not in response.cookies


def test_login_form_preserves_local_destination(client):
    url = reverse('cbase_auth_login')
    destination = '/account/?one=1&two=2'
    response = client.get(url, {'next': destination})
    assert b'?next=/account/%3Fone%3D1%26two%3D2' in response.content
    response = client.get(url, {'next': '//other.example/'})
    assert response.context['redirect_to'] == '/'


@pytest.mark.parametrize('form_class', [forms.PasswordForm, forms.AdminForm])
def test_missing_new_passwords_are_validation_errors(form_class, monkeypatch):
    authenticate = Mock()
    monkeypatch.setattr(forms, 'authenticate', authenticate)
    form = form_class({'old_password': 'test'}, request=Mock())
    assert not form.is_valid()
    assert 'password1' in form.errors
    assert 'password2' in form.errors
    authenticate.assert_not_called()
