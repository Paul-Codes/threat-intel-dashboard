"""Data shapes shared by the pipeline.

`Extraction` is also the schema Claude must answer in (structured outputs), so
keep field descriptions clear: they are part of the prompt.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Actor(BaseModel):
    name: str = Field(description="Most widely used name for the threat actor or group, e.g. 'APT29'.")
    aliases: list[str] = Field(description="Other names for the same actor mentioned in the article, e.g. 'Cozy Bear', 'Midnight Blizzard'.")
    motivation: Literal["espionage", "financial", "hacktivism", "destructive", "unknown"]
    attributed_country: str | None = Field(description="Country the article attributes the actor to, if stated. Null if not stated.")
    evidence: str = Field(description="Short quote (under 25 words) copied from the article that links this actor to the activity.")
    attribution: Literal["confirmed", "suspected", "mentioned"] = Field(description=(
        "confirmed = the article (or a named vendor/agency it cites) attributes the activity to this actor; "
        "suspected = attribution is hedged ('possibly', 'overlaps with', 'likely'); "
        "mentioned = the actor is only referenced (history, comparison, a list) and is not behind this activity."))


class Technique(BaseModel):
    attack_id: str = Field(description="MITRE ATT&CK technique ID such as 'T1566' or 'T1059.001'. Only use real IDs you are confident match the described behaviour.")
    behaviour: str = Field(description="One short phrase describing what the attacker did, as described in the article.")


class Ioc(BaseModel):
    type: Literal["ip", "domain", "url", "hash", "email", "other"]
    value: str = Field(description="The indicator exactly as written in the article (keep any defanging such as hxxp or [.]).")
    role: Literal["c2", "payload_delivery", "phishing", "exfiltration", "scanner_or_bruteforce",
                  "compromised_or_legitimate", "sinkhole", "unknown"] = Field(description=(
        "What the indicator is used for, per the article: c2 = command-and-control server; payload_delivery = "
        "hosts or is a malware download/sample; phishing = phishing page or sender; exfiltration = data theft "
        "destination; scanner_or_bruteforce = scanning or password-spraying source; compromised_or_legitimate = "
        "a legitimate or hijacked site/service that was abused; sinkhole = researcher-controlled sinkhole; "
        "unknown if the article doesn't say."))


class Affected(BaseModel):
    vendor: str = Field(description="Vendor of the affected or targeted product, e.g. 'Microsoft', 'Fortinet'.")
    product: str = Field(description="Product name without the vendor, e.g. 'Exchange Server', 'FortiOS'.")
    versions: str = Field(description="Affected versions as stated, e.g. '7.0.0 to 7.0.13'. Empty string if not stated.")


class Victim(BaseModel):
    organisation: str = Field(description="The organisation or group hit or targeted, e.g. 'Global Affairs Canada', or a description such as 'UK local councils' if unnamed.")
    sector: str = Field(description="Its sector, e.g. 'government', 'defense', 'healthcare'.")
    country: str = Field(description="Where it is, e.g. 'Canada'. Empty string if not stated.")


class Preconditions(BaseModel):
    internet_facing: Literal["yes", "no", "unknown"] = Field(description="Is exploitation or the attack aimed at internet-facing systems?")
    auth_required: Literal["yes", "no", "unknown"] = Field(description="Does exploitation need valid credentials or an authenticated session?")
    user_interaction: Literal["yes", "no", "unknown"] = Field(description="Does the attack need a user to click, open or run something?")


class Extraction(BaseModel):
    """What Claude extracts from one article."""

    relevant: bool = Field(description="False if the article is not about cyber threats (e.g. product marketing, events, opinion with no threat content).")
    summary: str = Field(description="Two-sentence factual summary for a threat analyst.")
    severity: Literal["low", "medium", "high", "critical"] = Field(description="Impact for defenders: critical = active mass exploitation or major breach.")
    actors: list[Actor]
    malware: list[str] = Field(description="Named malware families, ransomware strains or tools used by attackers.")
    cves: list[str] = Field(description="CVE IDs mentioned, e.g. 'CVE-2026-12345'.")
    techniques: list[Technique]
    sectors: list[str] = Field(description="Targeted industry sectors, e.g. 'healthcare', 'government', 'finance'.")
    countries: list[str] = Field(description="Countries where the victims or targets of THIS activity are (not the attacker's, and not countries only mentioned for comparison or context).")
    victims: list[Victim] = Field(description="The organisations or groups hit or targeted in THIS activity, each with its own sector and country. Leave out ones only mentioned for comparison. Empty if none are described.")
    iocs: list[Ioc] = Field(description="Indicators of compromise listed in the article. Empty if none.")
    affected: list[Affected] = Field(description="Products or services that are vulnerable, exploited or targeted. Empty if none are named.")
    platforms: list[str] = Field(description="Affected platforms, from: Windows, macOS, Linux, Android, iOS, network appliance, ICS/OT, web application, Microsoft 365, Azure, AWS, Google Cloud, SaaS, other.")
    regions: list[str] = Field(description="Targeted regions if stated, e.g. 'Europe', 'Middle East', 'Asia-Pacific'. Empty if not stated.")
    preconditions: Preconditions
