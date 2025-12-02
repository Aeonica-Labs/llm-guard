# Contributing to aisec-detect

Thank you for your interest in contributing to aisec-detect! This document provides guidelines for contributing to the project.

## Code of Conduct

Be respectful and constructive in all interactions. We're building security tools to protect people - let's do it collaboratively.

## How to Contribute

### Reporting Issues

**Bug Reports:**
- Search existing issues first
- Include Python version and OS
- Provide minimal reproduction steps
- Include actual vs expected behavior

**False Positives/Negatives:**
- Sample text (redact actual sensitive data)
- Which detector flagged (or missed) it
- Expected behavior

**Security Issues:**
- Email security@aeonica.com directly
- Do NOT open public issues for security vulnerabilities

### Pull Requests

1. **Fork** the repository
2. **Create a branch**: `git checkout -b feature/your-feature`
3. **Make changes** following our style guide
4. **Add tests** for new functionality
5. **Run tests**: `pytest tests/ -v`
6. **Submit PR** with clear description

## Development Setup

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/aisec-detect
cd aisec-detect

# Create virtual environment
python -m venv venv
source venv/bin/activate  # or `venv\Scripts\activate` on Windows

# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run linting
ruff check src/
black --check src/
mypy src/
```

## Code Style

- **Formatter**: Black (line length 100)
- **Linter**: Ruff
- **Type hints**: Required for all public APIs
- **Docstrings**: Google style

Example:
```python
def detect_pii(text: str, language: str = "en") -> Dict[str, Any]:
    """
    Detect PII in text.

    Args:
        text: The text to analyze.
        language: Language code (default: "en").

    Returns:
        Dictionary with detection results:
        - detected: Whether PII was found
        - types: List of PII types found
        - locations: List of match objects
    """
    pass
```

## Adding Detection Patterns

### PII Patterns

1. Add to `src/aisec_detect/detectors/pii.py`:

```python
self.patterns['your_pattern_name'] = r'your-regex-here'
```

2. Add tests in `tests/test_pii.py`:

```python
def test_detect_your_pattern(self):
    result = self.detector.detect("sample text with pattern")
    assert result['detected'] is True
    assert 'your_pattern_name' in result['types']
```

### Injection Patterns

1. Add to `src/aisec_detect/detectors/injection.py`:

```python
self.attack_patterns.append(
    (r'your-pattern', 'attack_type', 0.85)  # pattern, type, confidence
)
```

2. Add tests in `tests/test_injection.py`

### Secrets Patterns

1. Add to `src/aisec_detect/detectors/secrets.py`:

```python
self.secret_patterns['your_secret_type'] = r'your-pattern'
```

2. Add tests in `tests/test_secrets.py`

## Testing Guidelines

- Every new feature needs tests
- Every bug fix needs a regression test
- Test both positive and negative cases
- Use descriptive test names

```python
def test_detect_ssn_with_dashes(self):
    """Test SSN detection with standard dash format."""
    pass

def test_reject_invalid_ssn_format(self):
    """Test that invalid SSN formats are not detected."""
    pass
```

## Performance Considerations

- Core library has **zero dependencies**
- Optional features use extras (`[nlp]`, `[ml]`)
- Benchmark new patterns for performance impact
- Regex patterns should be compiled once at init

## Documentation

- Update README.md for new features
- Add docstrings to all public functions
- Include usage examples
- Update CHANGELOG.md

## Release Process

Releases are managed by maintainers. To request a release:
1. Ensure all tests pass
2. Update CHANGELOG.md
3. Open an issue requesting release

## Questions?

- Open a GitHub issue for questions
- Join discussions in existing issues
- Email opensource@aeonica.com for private matters

---

Thank you for contributing to LLM security!
