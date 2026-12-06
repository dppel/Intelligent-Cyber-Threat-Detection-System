# Contributing

Guidelines for contributing to the Intelligent Cyber Threat Detection System.

## Code Standards

1. **Separation of Concerns**: Keep FastAPI routes, business logic services, ML modules, and database models decoupled.
2. **Type Hints**: Use explicit type annotations for new Python functions and methods.
3. **Pydantic v2**: Use Pydantic v2 syntax (`model_config = ConfigDict(...)`) instead of deprecated v1 `class Config`.
4. **Timezone-Aware Datetimes**: Use `datetime.now(timezone.utc)` instead of `datetime.utcnow()`.
5. **Formatting**: Follow PEP 8 conventions.

## Testing

Backend tests use `pytest` with an isolated in-memory SQLite database.

```powershell
cd backend
$env:PYTHONPATH=".;.."
pytest tests/ -v
```

All tests should pass before opening a pull request.

## Dashboard Conventions

- Dashboard modules live under `dashboard/components/` and use shared theme helpers from `dashboard/theme.py`.
- Data access goes through `dashboard/data_service.py` rather than querying SQLAlchemy models directly inside UI components.

## Pull Request Checklist

- [ ] Code follows PEP 8 and includes type hints.
- [ ] Backend test suite (`pytest tests/ -v`) passes.
- [ ] Relevant documentation in `README.md` or `docs/` is updated.
