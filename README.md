# c-base member interface

## Development setup

Use Python 3.13, Git and Bash. Building `python-ldap` on Debian or Ubuntu
also requires a C compiler and development headers for Python, OpenLDAP,
SASL and OpenSSL. Install the headers matching your Python interpreter.

```sh
git clone https://github.com/c-base/cbmi.git
cd cbmi
bash dev_env_setup.sh
source .venv/bin/activate
```

The script initializes the Bootstrap submodule, creates a local virtual
environment and installs the pinned dependencies. Set `PYTHON` to the path
of your Python 3.13 executable if it is not on your search path.

## Run the checks

Pytest uses in-memory SQLite and local test settings. A fresh checkout needs
no `.env`, real credentials or running LDAP or cteward service for these checks.

```sh
python -m pytest
python manage.py check --settings=cbmi.testing
python manage.py makemigrations --check --dry-run --settings=cbmi.testing
```

## Run the site locally

Copy `.env.example` to `.env` and fill in a fresh secret key and your
development LDAP and cteward URLs. The sign-in flow needs a working directory
service. Use local hostnames for development and enable Django debug mode only
for local testing. The default database is `cbmi/cbmi.db`.

```sh
python manage.py migrate
python manage.py runserver 127.0.0.1:8000
```
