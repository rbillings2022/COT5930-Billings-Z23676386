import operator
from typing import Annotated, List

from pydantic import BaseModel, Field


class Section(BaseModel):
    IP: str = Field(
        description="IP number",
    )
    analysis: str = Field(
        description="Overview of the assessment based on what VirusTotal gives the LLM",
    )


class Sections(BaseModel):
    sections: List[Section] = Field(
        description="Sections of the report.",
    )
