from unittest.mock import Mock

import pytest
from django.urls import reverse

from account import views


@pytest.fixture
def member(client, django_user_model, monkeypatch, settings):
    settings.CBASE_GASTRO_KEY = 'test'
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    member = Mock()
    member.to_dict.return_value = {}
    member.get.return_value = None
    monkeypatch.setattr(views, 'retrieve_member', lambda request: member)
    return member


@pytest.mark.django_db
@pytest.mark.parametrize('route, prefix, attribute', [
    ('clabpin', 'c_lab_pin', 'c-labPIN'),
    ('gastropin', 'gastropin', 'gastroPIN'),
    ('sippin', 'sippin', 'sipPIN'),
])
class TestPinForms:
    @pytest.mark.parametrize('first, repeat', [
        ('0123', '0124'), ('1234', ''), ('123', '123'),
        ('123456789', '123456789'), ('abcd', 'abcd'), ('１２３４', '１２３４'),
    ])
    def test_invalid_pin_is_not_saved(self, client, member, route, prefix,
                                      attribute, first, repeat):
        response = client.post(reverse(route), {
            prefix + '1': first, prefix + '2': repeat,
        })

        assert response.status_code == 200
        assert response.context['form'].errors
        member.set.assert_not_called()
        member.save.assert_not_called()

    def test_confirmed_pin_is_saved_once(self, client, member, route, prefix,
                                          attribute):
        response = client.post(reverse(route), {
            prefix + '1': '0123', prefix + '2': '0123',
        })

        assert response.status_code == 200
        assert response.context['message']
        member.set.assert_called_once()
        assert member.set.call_args.args[0] == attribute
        if route == 'sippin':
            assert member.set.call_args.args[1] == '0123'
        member.save.assert_called_once_with()
