from unittest.mock import Mock

import pytest
import requests
from django.urls import reverse

from account import views


@pytest.mark.parametrize('payload', [
    None, False, 42, [], {}, {'results': None},
    {'Crewname': 'bob'},
    {'results': [{'Crewname': 'bob'}, {'Crewname': 'carol'}]},
    {'results': [None, {}, {'name': 'unknown'}]},
    {'results': [{'Crewname': 'Alice'}, {'Crewname': 'alice'}]},
])
def test_missing_or_ambiguous_member(monkeypatch, payload):
    response = Mock(status_code=200)
    response.json.return_value = payload
    monkeypatch.setattr(views.requests, 'get', Mock(return_value=response))
    assert views.cteward_member('alice', 'test') is None


@pytest.mark.django_db
@pytest.mark.parametrize('contributions', [
    requests.Timeout(), {'years': ['invalid'], 'contracts': 1},
    {'contracts': [None, {'Summen': {'items': 'invalid'}}]},
])
def test_member_survives_bad_contributions(client, django_user_model, monkeypatch,
                                           contributions):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    monkeypatch.setattr(views, 'get_ldap_password', lambda request: 'test')
    records = {'results': [{'Crewname': 'bob'}, {'Crewname': 'Alice'}]}

    def get(url, **kwargs):
        response = Mock(status_code=200)
        if url.endswith('/contributions'):
            if isinstance(contributions, Exception):
                raise contributions
            response.json.return_value = contributions
        else:
            response.json.return_value = records
        return response

    monkeypatch.setattr(views.requests, 'get', get)
    response = client.get(reverse('memberstatus'))
    assert response.status_code == 200
    assert b'Alice' in response.content
    assert b'bob' not in response.content


@pytest.mark.django_db
def test_contributions_survive_missing_member(client, django_user_model, monkeypatch):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    monkeypatch.setattr(views, 'get_ldap_password', lambda request: 'test')
    contributions = {
        'years': {'2024': {}, '2025': {}},
        'contracts': [{'Vertragsnummer': 7, 'Summen': {'Annual fee': {'paid': 100}}}],
    }
    monkeypatch.setattr(views, 'cteward_get',
                        Mock(side_effect=[contributions, {'Crewname': 'bob'}]))
    response = client.get(reverse('memberstatus'))

    assert response.status_code == 200
    assert b'bob' not in response.content
    assert response.content.index(b'year-2025') < response.content.index(b'year-2024')
    assert b'Annual fee' in response.content
    assert b'<td>100</td>' in response.content


def test_cteward_connection_failure(monkeypatch):
    get = Mock(side_effect=requests.exceptions.SSLError())
    monkeypatch.setattr(views.requests, 'get', get)
    assert views.cteward_member('alice', 'test') is None
    assert get.call_args.kwargs.get('verify', True) is True
    assert get.call_args.kwargs['timeout'] == (3, 8)
