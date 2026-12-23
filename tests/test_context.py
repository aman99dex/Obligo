import pytest
from pydantic import ValidationError

from obligo.core.context import Company, Context


def test_minimal_context_validates_with_defaults():
    ctx = Context(
        deployment_model="internal", company=Company(employee_count=5, total_funding_usd=0)
    )
    assert ctx.customers_pay is False
    assert ctx.you_are_the_operator is True
    assert ctx.source_is_proprietary is True
    assert ctx.you_offer_as_managed_service is False


def test_context_rejects_unknown_field():
    with pytest.raises(ValidationError):
        Context(
            deployment_model="internal",
            company=Company(employee_count=5, total_funding_usd=0),
            not_a_real_field=True,
        )


def test_context_rejects_invalid_deployment_model():
    with pytest.raises(ValidationError):
        Context(deployment_model="cloud", company=Company(employee_count=5, total_funding_usd=0))
