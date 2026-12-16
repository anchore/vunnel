from collections.abc import Generator as IterGenerator
from dataclasses import dataclass, field
from typing import Annotated, Any

from pydantic import ConfigDict, Field, TypeAdapter

from vunnel.utils import jsonio


@dataclass(slots=True)
class CVSS_V3:
    # normal CSAF is snake_case, but embeds camelCase CVSS objects (read and written by alias)
    # required per CVSS v3.0/v3.1 schema
    base_score: Annotated[float, Field(alias="baseScore")]
    base_severity: Annotated[str, Field(alias="baseSeverity")]
    vector_string: Annotated[str, Field(alias="vectorString")]
    version: Annotated[str, Field(alias="version")]
    # optional per spec (derivable from vector string)
    attack_complexity: Annotated[str | None, Field(alias="attackComplexity")] = None
    attack_vector: Annotated[str | None, Field(alias="attackVector")] = None
    availability_impact: Annotated[str | None, Field(alias="availabilityImpact")] = None
    confidentiality_impact: Annotated[str | None, Field(alias="confidentialityImpact")] = None
    integrity_impact: Annotated[str | None, Field(alias="integrityImpact")] = None
    privileges_required: Annotated[str | None, Field(alias="privilegesRequired")] = None
    scope: Annotated[str | None, Field(alias="scope")] = None
    user_interaction: Annotated[str | None, Field(alias="userInteraction")] = None


@dataclass(slots=True)
class CVSS_V2:
    # normal CSAF is snake_case, but embeds camelCase CVSS objects (read and written by alias)
    # required per CVSS v2.0 schema
    base_score: Annotated[float, Field(alias="baseScore")]
    vector_string: Annotated[str, Field(alias="vectorString")]
    version: Annotated[str, Field(alias="version")]
    # optional per spec (derivable from vector string)
    access_complexity: Annotated[str | None, Field(alias="accessComplexity")] = None
    access_vector: Annotated[str | None, Field(alias="accessVector")] = None
    authentication: Annotated[str | None, Field(alias="authentication")] = None
    availability_impact: Annotated[str | None, Field(alias="availabilityImpact")] = None
    confidentiality_impact: Annotated[str | None, Field(alias="confidentialityImpact")] = None
    integrity_impact: Annotated[str | None, Field(alias="integrityImpact")] = None


@dataclass(slots=True)
class Reference:
    category: str
    summary: str
    url: str


@dataclass(slots=True)
class Note:
    category: str
    text: str
    title: str


@dataclass(slots=True)
class ProductStatus:
    # all 8 properties defined by the CSAF 2.0 spec (section 3.2.3.9); RHEL's CSAF only
    # ever populates fixed/known_affected/known_not_affected/under_investigation, but
    # other publishers (e.g. SUSE) use the full set.
    first_affected: list[str] = field(default_factory=list)
    first_fixed: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    known_affected: list[str] = field(default_factory=list)
    known_not_affected: list[str] = field(default_factory=list)
    last_affected: list[str] = field(default_factory=list)
    recommended: list[str] = field(default_factory=list)
    under_investigation: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Threat:
    category: str
    details: str
    product_ids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CWE:
    id: str
    name: str


@dataclass(slots=True)
class Flag:
    label: str
    product_ids: list[str]


@dataclass(slots=True)
class VulnID:
    system_name: str
    text: str


@dataclass(slots=True)
class Remediation:
    category: str
    details: str
    product_ids: list[str]
    date: str | None = None
    url: str | None = None


@dataclass(slots=True)
class Score:
    products: list[str]
    cvss_v3: CVSS_V3 | None = None
    cvss_v2: CVSS_V2 | None = None


@dataclass(slots=True)
class Vulnerability:
    title: str
    cve: str
    cwe: CWE | None = None
    discovery_date: str | None = None
    flags: list[Flag] = field(default_factory=list)
    ids: list[VulnID] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    product_status: ProductStatus | None = None
    references: list[Reference] | None = None
    release_date: str | None = None
    remediations: list[Remediation] = field(default_factory=list)
    scores: list[Score] = field(default_factory=list)
    threats: list[Threat] = field(default_factory=list)


@dataclass(slots=True)
class FullProductName:
    name: str
    product_id: str


@dataclass(slots=True)
class Relationship:
    category: str
    full_product_name: FullProductName
    product_reference: str
    relates_to_product_reference: str


@dataclass(slots=True)
class ProductIdentificationHelper:
    cpe: str | None = None
    purl: str | None = None


@dataclass(slots=True)
class Product:
    name: str
    product_id: str
    product_identification_helper: ProductIdentificationHelper | None = None


@dataclass(slots=True)
class Branch:
    category: str
    name: str
    branches: list["Branch"] = field(default_factory=list)
    product: Product | None = None

    def purl(self) -> str | None:
        if self.product and self.product.product_identification_helper:
            return self.product.product_identification_helper.purl
        return None

    def cpe(self) -> str | None:
        if self.product and self.product.product_identification_helper:
            return self.product.product_identification_helper.cpe
        return None

    def product_id(self) -> str | None:
        if self.product:
            return self.product.product_id
        return None

    def product_branches(self) -> IterGenerator["Branch"]:
        yield self
        for b in self.branches:
            yield from b.product_branches()

    def product_version_branches(self) -> IterGenerator["Branch"]:
        for b in self.product_branches():
            if b.category == "product_version":
                yield b

    def product_name_branches(self) -> IterGenerator["Branch"]:
        for b in self.product_branches():
            if b.category == "product_name":
                yield b


@dataclass(slots=True)
class ProductTree:
    relationships: list[Relationship] = field(default_factory=list)
    branches: list[Branch] = field(default_factory=list)
    # caches for runtime efficiency, not part of spec. init=False keeps them out of pydantic's
    # validation and dumps; pydantic still calls __post_init__ after validation to fill them.
    product_id_to_parent: dict[str, str] = field(init=False)
    product_id_to_purl: dict[str, str] = field(init=False)
    product_id_to_cpe: dict[str, str] = field(init=False)

    def __post_init__(self) -> None:
        self.product_id_to_parent = {}
        for r in self.relationships:
            self.product_id_to_parent[r.full_product_name.product_id] = r.relates_to_product_reference

        self.product_id_to_purl = {}
        self.product_id_to_cpe = {}
        for b in self.product_branches():
            pid = b.product_id()
            if not pid:
                continue
            purl = b.purl()
            if purl:
                self.product_id_to_purl[pid] = purl
            cpe = b.cpe()
            if cpe:
                self.product_id_to_cpe[pid] = cpe

    def product_branches(self) -> IterGenerator[Branch]:
        for b in self.branches:
            yield from b.product_branches()

    def parent(self, product_id: str) -> str | None:
        return self.product_id_to_parent.get(product_id)

    def purl_for_product_id(self, product_id: str) -> str | None:
        return self.product_id_to_purl.get(product_id)

    def cpe_for_product_id(self, product_id: str) -> str | None:
        return self.product_id_to_cpe.get(product_id)


@dataclass(slots=True)
class AggregateSeverity:
    namespace: str
    text: str


@dataclass(slots=True)
class TLP:
    label: str
    url: str


@dataclass(slots=True)
class Distribution:
    text: str
    tlp: TLP


@dataclass(slots=True)
class Publisher:
    # spec section 3.2.1.8: only category/name/namespace are mandatory --
    # contact_details and issuing_authority are both optional (SUSE's docs omit
    # issuing_authority entirely).
    category: str
    name: str
    namespace: str
    contact_details: str | None = None
    issuing_authority: str | None = None


@dataclass(slots=True)
class GeneratorEngine:
    name: str
    version: str


@dataclass(slots=True)
class Generator:
    date: str
    engine: GeneratorEngine


@dataclass(slots=True)
class RevisionEntry:
    date: str
    number: str  # yes, really
    summary: str


@dataclass(slots=True)
class Tracking:
    current_release_date: str
    generator: Generator
    id: str
    initial_release_date: str
    revision_history: list[RevisionEntry]
    status: str
    version: str


@dataclass(slots=True)
class Document:
    category: str
    csaf_version: str
    publisher: Publisher
    title: str
    tracking: Tracking
    aggregate_severity: AggregateSeverity | None = None
    distribution: Distribution | None = None
    lang: str | None = None
    notes: list[Note] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)


@dataclass(slots=True)
class CSAFDoc:
    document: Document
    # spec section 3.2: only `document` is mandatory -- `product_tree` and
    # `vulnerabilities` are both optional. A publisher can validly emit a
    # document-only CSAF doc (e.g. SUSE does this for CVEs it has decided don't
    # apply to any of its products).
    product_tree: ProductTree | None = None
    vulnerabilities: list[Vulnerability] = field(default_factory=list)

    # pydantic applies this to every nested dataclass that has no config of its own (all of them):
    # reject NaN/Infinity in the CVSS scores like orjson did, and accept a JSON number in a str field
    # (e.g. CVSS `"version": 3.1`) like mashumaro did. Pydantic formats the number, not str(float) as
    # mashumaro did, so `3.0` becomes "3" rather than "3.0". The config only takes
    # effect through _CSAF_ADAPTER, so parse with from_json. Dump with to_dict only: jsonio.dumps
    # (pydantic_core.to_json) ignores Field aliases, so CVSS keys come out snake_case, and it
    # includes the init=False ProductTree caches.
    __pydantic_config__ = ConfigDict(allow_inf_nan=False, coerce_numbers_to_str=True)

    @classmethod
    def from_json(cls, data: bytes | str) -> "CSAFDoc":
        # jsonio also rejects NaN/Infinity literals outside float fields, which the config above does not
        return jsonio.validate_json(_CSAF_ADAPTER, data)

    def to_dict(self) -> dict[str, Any]:
        # every list-typed CSAF property is optional-when-empty per spec (arrays are `minItems: 1`
        # where present, and a leaf Branch must not carry `branches`, spec section 3.2.2.1), and
        # optional scalars are omitted rather than null. Every defaulted field here defaults to
        # None or [] (test_csaf_types pins this), so exclude_defaults + exclude_none drop exactly
        # those keys. `Vulnerability.references` defaults to None, so an explicit [] is kept.
        return _CSAF_ADAPTER.dump_python(self, by_alias=True, exclude_none=True, exclude_defaults=True)


_CSAF_ADAPTER: TypeAdapter[CSAFDoc] = TypeAdapter(CSAFDoc)


def from_path(path: str) -> CSAFDoc:
    with open(path, "rb") as fh:
        return CSAFDoc.from_json(fh.read())
