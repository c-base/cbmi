from unittest.mock import Mock

import ldap
import pytest
from django.urls import reverse

from account import cbase_members, views


@pytest.fixture
def directory(monkeypatch):
    session = Mock()
    monkeypatch.setattr(ldap, 'initialize', lambda url: session)
    monkeypatch.setattr(cbase_members, 'get_ldap_password', lambda request: 'test')
    return session


@pytest.mark.django_db
def test_home_only_needs_directory_data(client, django_user_model, directory,
                                       monkeypatch):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    directory.search_s.side_effect = [
        [('uid=alice', {'uid': [b'alice'], 'mail': [b'alice@example.org'],
                        'externalEmail': [b'private@example.org']})],
        [('uid=alice', {'uid': [b'alice']}), ('uid=bob', {'uid': [b'bob']}),
         ('cn=missing', {}), (None, ['ldap://referral'])],
    ]
    api = Mock()
    monkeypatch.setattr(views, 'cteward_member', api)

    response = client.get(reverse('home'))

    assert response.status_code == 200
    api.assert_not_called()
    assert response.context['number_of_members'] == 2
    assert b'alice@example.org' in response.content
    assert b'private@example.org' not in response.content
    assert directory.search_s.call_args.kwargs['attrlist'] == ['uid']
    assert directory.unbind_s.call_count == 2


def test_unavailable_count_is_not_zero(directory):
    directory.search_s.side_effect = [[('uid=alice', {})], ldap.TIMEOUT()]
    member = cbase_members.MemberValues('alice', 'test')

    assert member.get_number_of_members() is None
    directory.set_option.assert_called_once_with(ldap.OPT_NETWORK_TIMEOUT, 5)
    assert directory.timeout == 5
    assert directory.unbind_s.call_count == 2


def test_admin_choices_still_include_names_and_ids(directory):
    directory.search_s.side_effect = [
        [('uid=alice', {})],
        [('uid=bob', {'uid': [b'bob']}), ('cn=missing', {}),
         ('uid=alice', {'uid': [b'alice'], 'cn': [b'Alice'], 'uidNumber': [b'1']})],
    ]
    member = cbase_members.MemberValues('alice', 'test')

    assert member.list_users() == [('alice', 'alice (Alice, 1)'), ('bob', 'bob (, )')]
    assert directory.search_s.call_args.kwargs['attrlist'] == ['uid', 'cn', 'uidNumber']
    assert directory.unbind_s.call_count == 2
