"""Which detectors run, in which order, and which entity types exist."""

from tokenveil.detectors.base import Category, Detector
from tokenveil.detectors.injection import InjectionDetector
from tokenveil.detectors.phi import PhiDetector
from tokenveil.detectors.regex_pii import PiiDetector
from tokenveil.detectors.secrets import SecretsDetector

# Every entity type a detector can emit, with its category. Policies may only name
# these, so a typo in a policy file is an error instead of a silently dead rule.
ENTITY_CATEGORIES: dict[str, Category] = {
    **dict.fromkeys(
        ("AADHAAR", "PAN", "PHONE_NUMBER", "EMAIL", "SSN", "DATE_OF_BIRTH", "PERSON"), Category.PII
    ),
    **dict.fromkeys(("CREDIT_CARD", "IBAN", "IFSC", "UPI_ID"), Category.FINANCIAL),
    **dict.fromkeys(
        ("MEDICAL_RECORD_NUMBER", "ICD10_CODE", "MEDICATION", "CONDITION"), Category.PHI
    ),
    **dict.fromkeys(
        (
            "GOOGLE_API_KEY",
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GITHUB_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "SLACK_TOKEN",
            "SLACK_WEBHOOK",
            "JWT",
            "PRIVATE_KEY",
            "SECRET_ASSIGNMENT",
            "HIGH_ENTROPY_STRING",
        ),
        Category.SECRET,
    ),
    **dict.fromkeys(
        (
            "INSTRUCTION_OVERRIDE",
            "NEW_INSTRUCTIONS",
            "SYSTEM_PROMPT_EXTRACTION",
            "JAILBREAK",
            "DELIMITER_ATTACK",
            "ENCODED_PAYLOAD",
            "INDIRECT_INSTRUCTION",  # an order addressed to the model inside data
            "SYSTEM_PROMPT_LEAK",  # outbound: the reply repeats the system prompt
        ),
        Category.INJECTION,
    ),
}
KNOWN_ENTITY_TYPES = frozenset(ENTITY_CATEGORIES)


def default_detectors(
    *, enable_ner: bool = False, enable_llm_judge: bool = False
) -> list[Detector]:
    """Cheapest first. Optional layers are opt-in and must exist before they can run."""
    detectors: list[Detector] = [
        PiiDetector(),
        PhiDetector(),
        SecretsDetector(),
        InjectionDetector(),
    ]
    if enable_ner:
        raise NotImplementedError(
            "NER layer is not implemented yet; set TOKENVEIL_ENABLE_NER=false"
        )
    if enable_llm_judge:
        raise NotImplementedError(
            "LLM-judge layer is not implemented yet; set TOKENVEIL_ENABLE_LLM_JUDGE=false"
        )
    return detectors
