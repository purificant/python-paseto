# python version used to bootstrap local development environment
PYTHON_VERSION=3.15.2
PROJECT_NAME=python-paseto

# create virtual environment using pyenv
create-venv:
	# install target python version if it does not exist
	pyenv install --skip-existing ${PYTHON_VERSION}
	# create virtual environment
	pyenv virtualenv --force ${PYTHON_VERSION} ${PROJECT_NAME}
	# automatically activate virtual environment
	pyenv local ${PROJECT_NAME}

# remove all installed packages from active virtual environment
clean:
	pip freeze | cut -d ' ' -f1 | xargs --no-run-if-empty pip uninstall -y

# install project dependencies
install:
	# use latest pip
	python -m pip install --upgrade pip
	# use poetry for dependency management
	poetry install

# export dependencies for external build process
lock:
	# ensure lock file is up to date
	poetry lock
	# export requirements to simplify external build processes
	poetry export --with dev --output requirements-dev.txt
	# hash-pinned build tools for the release workflow
	poetry export --only release --output requirements-release.txt

# run tests
test:
	pytest --benchmark-disable

# run benchmark tests to compare performance between alternative implementations
benchmark:
	pytest --benchmark-enable

# check code coverage
coverage:
	coverage run -m pytest --benchmark-disable
	coverage report --fail-under=100
	coverage lcov # generate lcov report for coveralls github action

# lint code in local development
lint: format-code code-analysis

# check code linting during continuous integration
ci-lint: check-code-formatting code-analysis

# analyse and re-format code
format-code:
	# apply lint fixes, includes import sorting (I001)
	ruff check --fix .
	# format code
	ruff format .

# check code formatting without any changes
check-code-formatting:
	ruff format --check .

# static code analysis
code-analysis:
	# run static type checker
	mypy paseto tests --ignore-missing-imports
	# run static code analysis
	pylint paseto tests
	ruff check .

# build and test the entire project
build: lock install lint coverage

check-spelling:
	codespell

# install poetry using recommended way
get-poetry:
	pipx install poetry

# check for dependency updates
check-updates:
	poetry show --outdated

# audit dependencies for known vulnerabilities
audit:
	pip-audit

# update dependencies to latest versions
update:
	poetry update
	$(MAKE) lock
	pre-commit autoupdate
