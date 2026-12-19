import pytest
from django.urls import reverse

from account import views


@pytest.mark.django_db
@pytest.mark.parametrize('paginated', [False, True])
def test_memberstatus_hides_bank_identifiers(client, django_user_model,
                                            monkeypatch, paginated):
    user = django_user_model.objects.create_user(username='alice')
    client.force_login(user, backend='django.contrib.auth.backends.ModelBackend')
    monkeypatch.setattr(views, 'get_ldap_password', lambda request: 'test')
    member = {
        'Crewname': 'alice',
        'Bank': 'Example Bank',
        'IBAN': 'DE00123456789012345678',
        'BIC': 'TESTDEFFXXX',
    }

    def cteward_get(path, username, password):
        if path.endswith('/contributions'):
            return {'years': {}}
        return {'results': [member]} if paginated else member

    monkeypatch.setattr(views, 'cteward_get', cteward_get)
    response = client.get(reverse('memberstatus'))

    assert response.status_code == 200
    html = response.content.decode()
    assert 'Example Bank' in html
    for field in ('IBAN', 'BIC'):
        assert member[field] not in html
        assert field not in response.context['cteward']
