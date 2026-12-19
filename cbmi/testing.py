"""Use disposable local settings when running the Django test suite."""
import os

os.environ.update(
    CBMI_SECRET_KEY='cbmi-tests-only',
    CBMI_DB_PATH=':memory:',
    CBMI_LDAP_URL='ldap://127.0.0.1:1389',
    CBMI_CTEWARD_URL='http://127.0.0.1:18080',
    CBMI_GASTRO_KEY='test',
)

from .settings import *  # noqa: E402,F403
