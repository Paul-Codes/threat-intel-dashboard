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
    evidence: str = Field(description="Short quote (under 25 words) from the article that links this actor to the activity.")


class Technique(BaseModel):
    attack_id: str = Field(description="MITRE ATT&CK technique ID such as 'T1566' or 'T1059.001'. Only use real IDs you are confident match the described behaviour.")
    behaviour: str = Field(description="One short phrase describing what the attacker did, as described in the article.")


class Ioc(BaseModel):
    type: Literal["ip", "domain", "url", "hash", "email", "other"]
    value: str = Field(description="The indicator exactly as written in the article (keep any defanging such as hxxp or [.]).")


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
    countries: list[str] = Field(description="Targeted or victim countries (not the attacker's).")
    iocs: list[Ioc] = Field(description="Indicators of compromise listed in the article. Empty if none.")
