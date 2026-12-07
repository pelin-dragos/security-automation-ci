import security_automation_ci


def test_package_imports() -> None:
    assert security_automation_ci.__doc__ is None or isinstance(security_automation_ci.__doc__, str)
