# Contributing to Intelligent Cyber Threat Detection System

Thank you for your interest in contributing to the **Intelligent Cyber Threat Detection System**! This monorepository hosts a production-grade, portfolio-ready SOC monitoring platform combining AI anomaly models with traditional signature engines.

Please follow these guidelines to ensure smooth integration and maintainable production standards.

---

## 🏛️ Code Standards & Clean Architecture

1. **Decoupled Repositories & Services**: Maintain strict separation of concerns. Do not import FastAPI router specifics into analytical services, or storage models into core processing layers.
2. **Type Annotations**: All new Python functions must utilize explicit type hints (e.g. `from typing import Dict, Any, List, Optional`).
3. **Pydantic V2 Usage**: Align all data models and API schemas with Pydantic V2 definitions. Avoid deprecated V1 `class Config` layouts, preferring `model_config = ConfigDict(...)`.
4. **Timezone Awareness**: Always utilize timezone-aware datetimes when storing or serializing timestamps (e.g. `datetime.now(timezone.utc)`). Avoid `datetime.utcnow()` as it has been deprecated.

---

## 🧪 Testing Guidelines

We utilize **pytest** for our comprehensive verification integration suite. All tests execute using an isolated in-memory SQLite database context to guarantee clean boundaries.

### Executing the Backend Tests:
To verify changes:
1. Navigate to the backend folder:
   ```bash
   cd backend
   ```
2. Set the python path environment parameter:
   ```bash
   $env:PYTHONPATH=".;.."
   ```
3. Run the full pytest integration suite:
   ```bash
   ..\.venv\Scripts\pytest -v
   ```

All tests **must pass with zero failures and zero warning cascades** before proposing merge requests.

---

## 🎨 UI/UX Styling Conventions

Our Flutter dashboard is designed using a stunning, highly premium **cyberpunk-themed visual layout**:
- **Harmonious HSL Colors**: Use a dark slate background (`0xFF090D16`), deep Navy panels (`0xFF131B2E`), glowing neon accent highlights, and thin border borders (`0xFF1E293B`).
- **Modern Typography**: Use Outfit and Orbitron fonts imported from Google Fonts for digital instrumentation styling.
- **Micro-Animations & Feedback**: Hover interactions, glassmorphism containers, and rotating loader sync states must feel responsive and tactile.

---

## 🚀 Pull Request Checklist

Before submitting a PR:
- [ ] Code is formatted cleanly and adheres to PEP 8 standards.
- [ ] All Pydantic V2 deprecations are cleared.
- [ ] No timezone-naive warnings are emitted.
- [ ] The full automated test suite passes perfectly.
- [ ] Documentation is updated in `/docs` to reflect your enhancements.
