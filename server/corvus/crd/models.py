from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from corvus.secrets.schemas import SecretInputsSpec

API_VERSION = "corvus.io/v1alpha1"


class CRDMetadata(BaseModel):
    name: str = Field(..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    directoryPath: str | None = None
    description: str = ""
    labels: dict[str, str] = Field(default_factory=dict)


class RBACRuleCRD(BaseModel):
    apiGroups: list[str] = Field(default_factory=lambda: ["corvus.io"])
    resources: list[str] = Field(..., min_length=1)
    verbs: list[str] = Field(..., min_length=1)


class RoleRefCRD(BaseModel):
    kind: Literal["ClusterRole", "Role"]
    name: str = Field(..., min_length=1, max_length=128)


class SubjectCRD(BaseModel):
    kind: Literal["User", "Group", "MachineAccount"]
    name: str = Field(..., min_length=1, max_length=256)


class ClusterRoleCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["ClusterRole"] = "ClusterRole"
    metadata: CRDMetadata
    rules: list[RBACRuleCRD] = Field(..., min_length=1)


class RoleCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["Role"] = "Role"
    metadata: CRDMetadata
    rules: list[RBACRuleCRD] = Field(..., min_length=1)


class ClusterRoleBindingCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["ClusterRoleBinding"] = "ClusterRoleBinding"
    metadata: CRDMetadata
    roleRef: RoleRefCRD
    subjects: list[SubjectCRD] = Field(..., min_length=1)


class RoleBindingCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["RoleBinding"] = "RoleBinding"
    metadata: CRDMetadata
    roleRef: RoleRefCRD
    subjects: list[SubjectCRD] = Field(..., min_length=1)


class SecretTypeSpecCRD(BaseModel):
    displayName: str = Field(..., min_length=1, max_length=256)
    description: str = ""
    inputs: SecretInputsSpec


class SecretTypeCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["SecretType"] = "SecretType"
    metadata: CRDMetadata
    spec: SecretTypeSpecCRD


class DirectorySpecCRD(BaseModel):
    path: str = Field(..., min_length=2)


class DirectoryCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["Directory"] = "Directory"
    metadata: CRDMetadata
    spec: DirectorySpecCRD


class MachineAccountSpecCRD(BaseModel):
    description: str = ""
    enabled: bool = True


class MachineAccountCRD(BaseModel):
    apiVersion: Literal["corvus.io/v1alpha1"] = API_VERSION
    kind: Literal["MachineAccount"] = "MachineAccount"
    metadata: CRDMetadata
    spec: MachineAccountSpecCRD = Field(default_factory=MachineAccountSpecCRD)


CRD_KIND_MAP: dict[str, type[BaseModel]] = {
    "ClusterRole": ClusterRoleCRD,
    "Role": RoleCRD,
    "ClusterRoleBinding": ClusterRoleBindingCRD,
    "RoleBinding": RoleBindingCRD,
    "SecretType": SecretTypeCRD,
    "Directory": DirectoryCRD,
    "MachineAccount": MachineAccountCRD,
}


def parse_crd_document(doc: dict[str, Any]) -> BaseModel:
    if not isinstance(doc, dict):
        raise ValueError("Each YAML document must be a mapping/object")
    api_version = doc.get("apiVersion")
    kind = doc.get("kind")
    if api_version != API_VERSION:
        raise ValueError(f"Unsupported apiVersion '{api_version}'; expected '{API_VERSION}'")
    if kind == "Secret":
        raise ValueError(
            "Plaintext Secret documents cannot be applied via YAML configuration; manage secret values via the GUI or API"
        )
    model_cls = CRD_KIND_MAP.get(str(kind))
    if not model_cls:
        raise ValueError(f"Unsupported kind '{kind}'. Supported kinds: {', '.join(CRD_KIND_MAP)}")
    return model_cls.model_validate(doc)
