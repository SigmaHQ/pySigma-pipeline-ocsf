from dataclasses import dataclass

from sigma.conditions import ConditionAND, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaTransformationError
from sigma.pipelines.base import Pipeline
from sigma.processing.conditions import (
    IncludeFieldCondition,
    LogsourceCondition,
    MatchStringCondition,
    RuleContainsDetectionItemCondition,
    RuleContainsFieldCondition,
)
from sigma.processing.conditions.base import RuleProcessingCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    ConvertTypeTransformation,
    DetectionItemFailureTransformation,
    FieldMappingTransformation,
    MapStringTransformation,
    ReplaceStringTransformation,
    RuleFailureTransformation,
)
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule
from sigma.types import SigmaString, SpecialChars

# Contains windows mappings in form of:
# {product: {service: {eventid: {field: value}}}}
ocsf_windows_eventid_mapping = {
    "windows": {
        "security": {
            4624: {"type_uid": 3002001},
            4625: {"type_uid": 3002001},
            4697: {"type_uid": 20100401},
            4728: {"class_name": "Group Management"},
        },
        "system": {
            7045: {"type_uid": 20100401},
        },
    }
}

# Zeek log services mapped by product + service (rules omit logsource.category)
ocsf_zeek_service_mapping = {
    "dns": {"class_name": "DNS Activity"},
    "http": {"class_name": "HTTP Activity"},
}

ocsf_generic_logsource_category_mapping = {  # map generic Sigma log source categories to OCSF Categories and Activities
    "application": {
        # "class_uid": 6002,
        "class_name": "Application Lifecycle",
        "category_uid": 6,
    },
    "antivirus": {
        # "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
    },
    # "clipboard_capture": 24,
    # "create_remote_thread": 8,
    "create_remote_thread": {"type_uid": 100704},
    "create_stream_hash": {"type_uid": 100103},
    "dns": {
        # "class_uid": 4003,
        "class_name": "DNS Activity",
    },
    "dns_query": {
        # "class_uid": 4003,
        "class_name": "DNS Activity",
    },
    "driver_load": {"type_uid": 100201},
    "firewall": {
        # "class_uid": 4001,
        "class_name": "Network Activity",
    },
    "file_access": {"type_uid": 100114},
    "file_change": {"type_uid": 100103},
    "file_delete": {"type_uid": 100104},
    "file_event": {"type_uid": 100101},
    "file_executable_detected": {"type_uid": 100101},
    "file_rename": {"type_uid": 100105},
    "image_load": {
        # "class_uid": 1007,
        "class_name": "Process Activity",
    },  # module loads are recognized by module.file.path, see below
    "network_connection": {"type_uid": 400101},
    # "pipe_created": [17, 18],
    "process_access": {"type_uid": 100703},
    "process_creation": {"type_uid": 100701},
    "process_tampering": {"type_uid": 100704},
    "process_termination": {"type_uid": 100702},
    # "raw_access_thread": 9,
    "registry_add": {"type_uid": 20100101},
    "registry_delete": {"type_uid": 20100104},
    "registry_event": {  # key and value events
        # "class_uid": 201001, 201002
        "class_name": ["Registry Key Activity", "Registry Value Activity"],
    },
    "registry_rename": {"type_uid": 20100105},
    "registry_set": {"type_uid": 20100202},
    "sysmon_error": {"type_uid": 600801},
    "ps_script": {"type_uid": 100901},
    "ps_module": {"type_uid": 100901},
    # "sysmon_status": [4, 16],
    # "wmi_event": [19, 20, 21],
    "proxy": {"class_name": "HTTP Activity"},
    "webserver": {"class_name": "HTTP Activity"},
}


# Sigma products of operating systems -> OCSF device.os.type_id
ocsf_os_type_mapping = {
    "windows": 100,
    "linux": 200,
    "macos": 300,
}


@dataclass
class UnsupportedCategoryCondition(RuleProcessingCondition):
    """
    Matches rules with a log source category that isn't mapped to an OCSF class. Such rules
    would be converted without a condition on the event class and match arbitrary events.
    """

    def match(self, rule: SigmaRule | SigmaCorrelationRule) -> bool:
        logsource = getattr(rule, "logsource", None)
        category = getattr(logsource, "category", None)
        return category is not None and category not in ocsf_generic_logsource_category_mapping


# Sysmon user fields ("DOMAIN\\user") are split into user.name and user.domain in OCSF
ocsf_user_fields = ["User", "ParentUser", "SourceUser"]
# Categories with mappings of user fields
ocsf_user_categories = [
    "file_delete",
    "file_event",
    "network_connection",
    "process_access",
    "process_creation",
    "registry_set",
]


def ocsf_user_categories_conditions() -> list[RuleProcessingCondition]:
    return [LogsourceCondition(category=category) for category in ocsf_user_categories]


def ocsf_user_items() -> list[ProcessingItem]:
    """
    Values of user fields are matched against the user name and the domain: a value
    "*\\user" (endswith) matches the user name, "DOMAIN\\*" (startswith) the domain, other
    values (e.g. contains AUTHORI) the user name or the domain. Values with domain and user name
    can't be matched because OCSF stores them in separate fields.
    """
    return [
        ProcessingItem(
            identifier="ocsf_user_name",
            transformation=ReplaceStringTransformation(r"^\*\\([^\\]+)$", r"\1"),
            field_name_conditions=[IncludeFieldCondition(fields=ocsf_user_fields)],
            rule_conditions=ocsf_user_categories_conditions(),
            rule_condition_linking=any,
        ),
        ProcessingItem(
            identifier="ocsf_user_domain",
            transformation=ReplaceStringTransformation(r"^([^\\]+)\\\*$", r"\1"),
            field_name_conditions=[IncludeFieldCondition(fields=ocsf_user_fields)],
            rule_conditions=ocsf_user_categories_conditions(),
            rule_condition_linking=any,
        ),
        ProcessingItem(
            identifier="ocsf_user_with_domain_unsupported",
            transformation=DetectionItemFailureTransformation(
                "User values with domain and user name can't be matched in OCSF, which stores "
                "them in the separate fields user.name and user.domain"
            ),
            field_name_conditions=[IncludeFieldCondition(fields=ocsf_user_fields)],
            rule_conditions=ocsf_user_categories_conditions(),
            rule_condition_linking=any,
            detection_item_conditions=[MatchStringCondition(cond="any", pattern=r".*\\")],
        ),
    ]


@dataclass
class RegistryTargetObjectTransformation(DetectionItemTransformation):
    """
    Sysmon's TargetObject of registry value events is the path of the key followed by the name
    of the value ("HKLM\\...\\Run\\Name"). OCSF stores the path of the key (reg_value.path) and
    the name of the value (reg_value.name) separately, so TargetObject values are split at each
    backslash into a condition on the path and the name. Additionally, values ending with a
    wildcard can match the path alone and values beginning with a wildcard the name alone. If
    key_field is set (rules for key and value events), the value can also match the path of a
    registry key.
    """

    key_field: str | None = None
    path_field: str = "reg_value.path"
    name_field: str = "reg_value.name"

    def _item(self, field: str, value: SigmaString) -> SigmaDetectionItem:
        return SigmaDetectionItem(field, [], [value], auto_modifiers=False)

    def _alternatives(self, value: SigmaString) -> SigmaDetection | SigmaDetectionItem:
        alternatives: list[SigmaDetectionItem | SigmaDetection] = []
        if self.key_field is not None:
            alternatives.append(self._item(self.key_field, value))
        backslashes = [i for i in range(len(value)) if value[i].s == ["\\"]]
        if value.endswith(SpecialChars.WILDCARD_MULTI):  # path of the key alone
            alternatives.append(self._item(self.path_field, value))
        if value.startswith(SpecialChars.WILDCARD_MULTI) and not backslashes:  # name alone
            alternatives.append(self._item(self.name_field, value))
        if backslashes:  # value names contain no backslashes: split at the last one
            i = backslashes[-1]
            path, name = value[:i], value[i + 1 :]
            items: list[SigmaDetectionItem | SigmaDetection] = [
                self._item(field, part)
                for field, part in ((self.path_field, path), (self.name_field, name))
                if len(part) > 0 and part.s != [SpecialChars.WILDCARD_MULTI]
            ]
            if len(items) == 1:
                alternatives.append(items[0])
            elif items:
                alternatives.append(SigmaDetection(items, item_linking=ConditionAND))
        if not alternatives:
            alternatives.append(self._item(self.path_field, value))
        if len(alternatives) == 1:
            return alternatives[0]
        return SigmaDetection(alternatives, item_linking=ConditionOR)

    def apply_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> SigmaDetection | SigmaDetectionItem | None:
        values = [value for value in detection_item.value if isinstance(value, SigmaString)]
        if detection_item.negated or len(values) != len(detection_item.value):
            raise SigmaTransformationError(
                "Only string values of TargetObject can be matched in OCSF registry events",
                source=detection_item.source,
            )
        return SigmaDetection(
            [self._alternatives(value) for value in values],
            item_linking=detection_item.value_linking,
        )


# Integrity levels: Sysmon name, mandatory label SID, OCSF integrity_id (caption = Sysmon name)
ocsf_integrity_levels = [
    ("Untrusted", "S-1-16-0", 1),
    ("Low", "S-1-16-4096", 2),
    ("Medium", "S-1-16-8192", 3),
    ("High", "S-1-16-12288", 4),
    ("System", "S-1-16-16384", 5),
    ("Protected", "S-1-16-20480", 6),
]
ocsf_integrity_fields = ["process.integrity", "actor.process.integrity"]
ocsf_integrity_levels_ids = {name: uid for name, _, uid in ocsf_integrity_levels}


def ocsf_integrity_items() -> list[ProcessingItem]:
    """
    The integrity level of a process is stored as enum integrity_id and optionally as caption
    in integrity. Integrity level values (names or mandatory label SIDs) are matched against
    both: the names and SIDs are mapped to the integrity_id numbers for integrity_id and SIDs are
    mapped to the names for integrity.
    """
    id_fields = [field + "_id" for field in ocsf_integrity_fields]
    variants = {
        variant: name
        for name, sid, _ in ocsf_integrity_levels
        for variant in (name, name.lower(), name.upper(), sid)
    }
    names: dict[str, str | list[str]] = {variant: name for variant, name in variants.items()}
    ids: dict[str, str | list[str]] = {
        variant: str(ocsf_integrity_levels_ids[name]) for variant, name in variants.items()
    }
    return [
        ProcessingItem(
            identifier="ocsf_integrity_fields",
            transformation=FieldMappingTransformation(
                {field: [field, field + "_id"] for field in ocsf_integrity_fields}
            ),
        ),
        ProcessingItem(
            identifier="ocsf_integrity_names",
            transformation=MapStringTransformation(names),
            field_name_conditions=[IncludeFieldCondition(fields=ocsf_integrity_fields)],
        ),
        ProcessingItem(
            identifier="ocsf_integrity_ids",
            transformation=MapStringTransformation(ids),
            field_name_conditions=[IncludeFieldCondition(fields=id_fields)],
        ),
        ProcessingItem(
            identifier="ocsf_integrity_unknown",
            transformation=DetectionItemFailureTransformation(
                "Integrity level must be one of "
                + ", ".join(name for name, _, _ in ocsf_integrity_levels)
                + " or a mandatory label SID"
            ),
            field_name_conditions=[IncludeFieldCondition(fields=id_fields)],
            detection_item_conditions=[
                MatchStringCondition(cond="any", pattern="^[0-9]+$", negate=True)
            ],
        ),
        ProcessingItem(
            identifier="ocsf_integrity_ids_numeric",
            transformation=ConvertTypeTransformation("num"),
            field_name_conditions=[IncludeFieldCondition(fields=id_fields)],
        ),
    ]


@Pipeline  # type: ignore
def ocsf_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="OCSF pipeline",
        allowed_backends=frozenset(),  # Set of identifiers of backends (from the backends mapping) that are allowed to use this processing pipeline. This can be used by frontends like Sigma CLI to warn the user about inappropriate usage.
        priority=20,  # The priority defines the order pipelines are applied. See documentation for common values.
        items=[
            ProcessingItem(  # Rules of categories without OCSF class can't be converted
                identifier="ocsf_unsupported_category",
                transformation=RuleFailureTransformation(
                    "The log source category of the rule is not supported by the OCSF pipeline"
                ),
                rule_conditions=[UnsupportedCategoryCondition()],
            ),
            ProcessingItem(  # Process Activity has no module load activity: require a loaded module
                identifier="ocsf_image_load_module_file_path",
                transformation=AddConditionTransformation(
                    {"module.file.path": None},  # type: ignore[dict-item]  # None = field is null
                    negated=True,
                ),
                rule_conditions=[LogsourceCondition(category="image_load")],
            ),
        ]
        + [
            ProcessingItem(  # Rules for an operating system only match events of this OS
                identifier=f"ocsf_os_{product}",
                transformation=AddConditionTransformation({"device.os.type_id": type_id}),
                rule_conditions=[LogsourceCondition(product=product)],
            )
            for product, type_id in ocsf_os_type_mapping.items()
        ]
        + [
            ProcessingItem(
                identifier=f"ocsf_{log_source}_{field}",
                transformation=AddConditionTransformation(
                    {
                        field: value,
                    }
                ),
                rule_conditions=[LogsourceCondition(category=log_source)],
            )
            for log_source, mappeddata in ocsf_generic_logsource_category_mapping.items()
            for field, value in sorted(mappeddata.items())
        ]
        # TargetObject of registry value events: path of the key and name of the value
        + [
            ProcessingItem(
                identifier="ocsf_registry_set_target_object",
                transformation=RegistryTargetObjectTransformation(),
                field_name_conditions=[IncludeFieldCondition(fields=["TargetObject"])],
                rule_conditions=[LogsourceCondition(category="registry_set")],
            ),
            ProcessingItem(
                identifier="ocsf_registry_event_target_object",
                transformation=RegistryTargetObjectTransformation(key_field="reg_key.path"),
                field_name_conditions=[IncludeFieldCondition(fields=["TargetObject"])],
                rule_conditions=[LogsourceCondition(category="registry_event")],
            ),
        ]
        # Create processing items for Windows according to Service and EventID
        + [
            ProcessingItem(
                identifier=f"ocsf_{mappedproduct}_{mappedservice}_{mappedeventid}_{field}",
                transformation=AddConditionTransformation(
                    {
                        field: value,
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product=mappedproduct),
                    LogsourceCondition(service=mappedservice),
                    RuleContainsFieldCondition(field="EventID"),
                    RuleContainsDetectionItemCondition(field="EventID", value=mappedeventid),
                ],
            )
            for mappedproduct, servicedata in ocsf_windows_eventid_mapping.items()
            for mappedservice, eventiddata in servicedata.items()
            for mappedeventid, mappeddata in eventiddata.items()
            for field, value in sorted(mappeddata.items())
        ]
        # Create processing items for Zeek according to service
        + [
            ProcessingItem(
                identifier=f"ocsf_zeek_{mappedservice}_{field}",
                transformation=AddConditionTransformation(
                    {
                        field: value,
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="zeek"),
                    LogsourceCondition(service=mappedservice),
                ],
            )
            for mappedservice, mappeddata in ocsf_zeek_service_mapping.items()
            for field, value in sorted(mappeddata.items())
        ]
        + ocsf_user_items()
        # Field mappings for categories
        + [
            ProcessingItem(  # Sysmon hash lists are "ALG=value,...", OCSF hashes[].value holds bare values
                identifier="ocsf_value_hashes_strip_algorithm",
                transformation=ReplaceStringTransformation(
                    r"(?i)\b(?:MD5|SHA1|SHA256|SHA384|SHA512|IMPHASH)=", ""
                ),
                rule_conditions=[
                    LogsourceCondition(category=category)
                    for category in (
                        "create_stream_hash",
                        "driver_load",
                        "image_load",
                        "process_creation",
                    )
                ],
                rule_condition_linking=any,
                field_name_conditions=[IncludeFieldCondition(fields=["Hashes", "Hash"])],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for application)
                identifier="ocsf_field_mappings_application",
                transformation=FieldMappingTransformation(
                    {
                        "objectRef.namespace": "unmapped.objectRef.namespace",
                        "objectRef.subresource": "unmapped.objectRef.subresource",
                        "objectRef.resource": "unmapped.objectRef.resource",
                        "EventLog": "metadata.log_name",
                        "InterfaceUuid": "unmapped.InterfaceUuid",
                        "OpNum": "unmapped.OpNum",
                        "apiGroup": "unmapped.apiGroup",
                        "capabilities": "unmapped.capabilities",
                        "verb": "unmapped.verb",
                        "EventID": "metadata.event_code",
                        "logtype": "unmapped.logtype",
                        "hostPath": "unmapped.hostPath",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="application")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for antivirus)
                identifier="ocsf_field_mappings_antivirus",
                transformation=FieldMappingTransformation(
                    {
                        "Filename": "evidences.file.name",
                        "Signature": "finding_info.analytic.name",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="antivirus")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for create_remote_thread)
                identifier="ocsf_field_mappings_create_remote_thread",
                transformation=FieldMappingTransformation(
                    {
                        "SourceImage": "actor.process.file.path",
                        "SourceParentImage": "actor.process.parent_process.file.path",
                        "SourceCommandLine": "actor.process.cmd_line",
                        "TargetImage": "process.file.path",
                        "TargetParentProcessId": "process.parent_process.pid",
                        "StartModule": "module.file.path",
                        "StartFunction": "module.function_name",
                        "StartAddress": "module.start_address",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="create_remote_thread")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for create_stream_hash)
                identifier="ocsf_field_mappings_create_stream_hash",
                transformation=FieldMappingTransformation(
                    {
                        "Hash": "file.hashes.value",
                        "Image": "actor.process.file.path",
                        "Contents": "unmapped.Contents",
                        "TargetFilename": "file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="create_stream_hash")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for dns)
                identifier="ocsf_field_mappings_dns",
                transformation=FieldMappingTransformation(
                    {
                        "answer": "answers.rdata",
                        "record_type": "query.type",
                        "query": "query.hostname",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="dns")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for dns_query)
                identifier="ocsf_field_mappings_dns_query",
                transformation=FieldMappingTransformation(
                    {
                        "QueryName": "query.hostname",
                        "Image": "actor.process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="dns_query")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for driver_load)
                identifier="ocsf_field_mappings_driver_load",
                transformation=FieldMappingTransformation(
                    {
                        "Hashes": "driver.file.hashes.value",
                        "ImageLoaded": "driver.file.path",
                        "Signed": "unmapped.Signed",
                        "Signature": "driver.file.signature.certificate.subject",
                        "SignatureStatus": "driver.file.signature.state",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="driver_load")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for firewall)
                identifier="ocsf_field_mappings_firewall",
                transformation=FieldMappingTransformation(
                    {
                        "src_ip": "src_endpoint.ip",
                        "dst_ip": "dst_endpoint.ip",
                        "action": "unmapped.action",
                        "blocked": "unmapped.blocked",
                        "dst_port": "dst_endpoint.port",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="firewall")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for file_access)
                identifier="ocsf_field_mappings_file_access",
                transformation=FieldMappingTransformation(
                    {
                        "ParentImage": "actor.process.parent_process.file.path",
                        "Image": "actor.process.file.path",
                        "FileName": "file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="file_access")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for file_change)
                identifier="ocsf_field_mappings_file_change",
                transformation=FieldMappingTransformation(
                    {
                        "CreationUtcTime": "file.created_time",
                        "Image": "actor.process.file.path",
                        "PreviousCreationUtcTime": "unmapped.PreviousCreationUtcTime",
                        "TargetFilename": "file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="file_change")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for file_delete)
                identifier="ocsf_field_mappings_file_delete",
                transformation=FieldMappingTransformation(
                    {
                        "User": ["actor.user.name", "actor.user.domain"],
                        "Image": "actor.process.file.path",
                        "TargetFilename": "file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="file_delete")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for file_event)
                identifier="ocsf_field_mappings_file_event",
                transformation=FieldMappingTransformation(
                    {
                        "IntegrityLevel": "actor.process.integrity",
                        "CreationUtcTime": "file.created_time",
                        "User": ["actor.user.name", "actor.user.domain"],
                        "ParentCommandLine": "actor.process.parent_process.cmd_line",
                        "ParentImage": "actor.process.parent_process.file.path",
                        "CommandLine": "actor.process.cmd_line",
                        "Image": "actor.process.file.path",
                        "TargetFilename": "file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="file_event")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for file_executable_detected)
                identifier="ocsf_field_mappings_file_executable_detected",
                transformation=FieldMappingTransformation(
                    {
                        "TargetFilename": "file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="file_executable_detected")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for file_rename)
                identifier="ocsf_field_mappings_file_rename",
                transformation=FieldMappingTransformation(
                    {
                        "Image": "actor.process.file.path",
                        "SourceFilename": "file.path",
                        "TargetFilename": "file_result.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="file_rename")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for image_load)
                identifier="ocsf_field_mappings_image_load",
                transformation=FieldMappingTransformation(
                    {
                        "FileVersion": "module.file.version",
                        "Company": "module.file.company_name",
                        "Hashes": "module.file.hashes.value",
                        "SignatureStatus": "module.file.signature.state",
                        "Signed": "unmapped.Signed",
                        "CommandLine": "process.cmd_line",
                        "Description": "module.file.desc",
                        "OriginalFileName": "module.file.internal_name",
                        "Image": "process.file.path",
                        "Signature": "module.file.signature.certificate.subject",
                        "Product": "module.file.product.name",
                        "ImageLoaded": "module.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="image_load")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for network_connection)
                identifier="ocsf_field_mappings_network_connection",
                transformation=FieldMappingTransformation(
                    {
                        "Computer": "device.hostname",
                        "DestinationIsIpv6": "unmapped.DestinationIsIpv6",
                        "User": ["actor.user.name", "actor.user.domain"],
                        "SourcePort": "src_endpoint.port",
                        "DestinationPort": "dst_endpoint.port",
                        "ParentImage": "actor.process.parent_process.file.path",
                        "CommandLine": "actor.process.cmd_line",
                        "SourceHostname": "src_endpoint.hostname",
                        "DestinationHostname": "dst_endpoint.hostname",
                        "SourceIsIpv6": "unmapped.SourceIsIpv6",
                        "Image": "actor.process.file.path",
                        "DestinationIp": "dst_endpoint.ip",
                        "SourceIp": "src_endpoint.ip",
                        "Initiated": "unmapped.Initiated",
                        "Protocol": "connection_info.protocol_name",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="network_connection")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for pipe_created)
                identifier="ocsf_field_mappings_pipe_created",
                transformation=FieldMappingTransformation(
                    {
                        "Image": "Image",
                        "PipeName": "PipeName",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="pipe_created")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for process_access)
                identifier="ocsf_field_mappings_process_access",
                transformation=FieldMappingTransformation(
                    {
                        "SourceCommandLine": "actor.process.cmd_line",
                        "SourceImage": "actor.process.file.path",
                        "GrantedAccess": "unmapped.GrantedAccess",
                        "Provider_Name": "metadata.log_provider",
                        "CallTrace": "unmapped.CallTrace",
                        "SourceUser": ["actor.user.name", "actor.user.domain"],
                        "TargetImage": "process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="process_access")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for process_creation)
                identifier="ocsf_field_mappings_process_creation",
                transformation=FieldMappingTransformation(
                    {
                        "GrandParentImage": "process.parent_process.parent_process.file.path",
                        "Hashes": "process.file.hashes.value",
                        "User": ["process.user.name", "process.user.domain"],
                        "CommandLine": "process.cmd_line",
                        "ParentCommandLine": "process.parent_process.cmd_line",
                        "Image": "process.file.path",
                        "Description": "process.file.desc",
                        "LogonId": "process.session.uid",
                        "CurrentDirectory": "process.working_directory",
                        "OriginalFileName": "process.file.internal_name",
                        "Provider_Name": "metadata.log_provider",
                        "ParentUser": [
                            "process.parent_process.user.name",
                            "process.parent_process.user.domain",
                        ],
                        "FileVersion": "process.file.version",
                        "Company": "process.file.company_name",
                        "Product": "process.file.product.name",
                        "ParentImage": "process.parent_process.file.path",
                        "IntegrityLevel": "process.integrity",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="process_creation")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for process_tampering)
                identifier="ocsf_field_mappings_process_tampering",
                transformation=FieldMappingTransformation(
                    {
                        "Type": "unmapped.Type",
                        "Image": "process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="process_tampering")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for process_termination)
                identifier="ocsf_field_mappings_process_termination",
                transformation=FieldMappingTransformation(
                    {
                        "Type": "unmapped.Type",
                        "Image": "process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="process_termination")],
            )
        ]
        + [
            ProcessingItem(  # c-uri-extension holds a bare extension, match it as URL path suffix
                identifier="ocsf_value_proxy_c_uri_extension",
                transformation=ReplaceStringTransformation(r"^\.?", "*.", interpret_special=True),
                rule_conditions=[LogsourceCondition(category="proxy")],
                field_name_conditions=[IncludeFieldCondition(fields=["c-uri-extension"])],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for proxy)
                identifier="ocsf_field_mappings_proxy",
                transformation=FieldMappingTransformation(
                    {
                        "cs-uri-stem": "http_request.url.path",
                        "sc-status": "http_response.code",
                        "c-useragent": "http_request.user_agent",
                        "dst_ip": "dst_endpoint.ip",
                        "cs-uri": "http_request.url.url_string",
                        "cs-method": "http_request.http_method",
                        "c-uri-extension": "http_request.url.path",
                        "cs-host": "http_request.url.hostname",
                        "c-uri": "http_request.url.url_string",
                        "cs-cookie": "http_request.http_headers.value",
                        "c-uri-query": "http_request.url.query_string",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="proxy")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for ps_classic_provider_start)
                identifier="ocsf_field_mappings_ps_classic_provider_start",
                transformation=FieldMappingTransformation(
                    {
                        "Data": "Data",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="ps_classic_provider_start")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for ps_classic_start)
                identifier="ocsf_field_mappings_ps_classic_start",
                transformation=FieldMappingTransformation(
                    {
                        "Data": "Data",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="ps_classic_start")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for ps_module)
                identifier="ocsf_field_mappings_ps_module",
                transformation=FieldMappingTransformation(
                    {
                        "ContextInfo": "unmapped.context_info",
                        "Payload": "script.script_content.value",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="ps_module")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for ps_script)
                identifier="ocsf_field_mappings_ps_script",
                transformation=FieldMappingTransformation(
                    {
                        "ScriptBlockText": "script.script_content.value",
                        "Path": "script.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="ps_script")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for raw_access_thread)
                identifier="ocsf_field_mappings_raw_access_thread",
                transformation=FieldMappingTransformation(
                    {
                        "Device": "Device",
                        "Image": "process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="raw_access_thread")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for registry_add)
                identifier="ocsf_field_mappings_registry_add",
                transformation=FieldMappingTransformation(
                    {
                        "EventType": "unmapped.EventType",
                        "TargetObject": "reg_key.path",
                        "Image": "actor.process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="registry_add")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for registry_delete)
                identifier="ocsf_field_mappings_registry_delete",
                transformation=FieldMappingTransformation(
                    {
                        "EventType": "unmapped.EventType",
                        "TargetObject": "reg_key.path",
                        "Image": "actor.process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="registry_delete")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for registry_event)
                identifier="ocsf_field_mappings_registry_event",
                transformation=FieldMappingTransformation(
                    {
                        "NewName": "unmapped.NewName",
                        "TargetObject": "reg_key.path",
                        "Image": "actor.process.file.path",
                        "EventType": "unmapped.EventType",
                        "EventID": "metadata.event_code",
                        "Details": "unmapped.Details",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="registry_event")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for registry_rename)
                identifier="ocsf_field_mappings_registry_rename",
                transformation=FieldMappingTransformation(
                    {
                        "EventType": "unmapped.EventType",
                        "TargetObject": "reg_key.path",
                        "Image": "actor.process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="registry_rename")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for registry_set)
                identifier="ocsf_field_mappings_registry_set",
                transformation=FieldMappingTransformation(
                    {
                        "User": ["actor.user.name", "actor.user.domain"],
                        "TargetObject": "reg_value.path",
                        "EventType": "unmapped.EventType",
                        "Details": "reg_value.data",
                        "Image": "actor.process.file.path",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="registry_set")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for sysmon_error)
                identifier="ocsf_field_mappings_sysmon_error",
                transformation=FieldMappingTransformation(
                    {
                        "Description": "message",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="sysmon_error")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for sysmon_status)
                identifier="ocsf_field_mappings_sysmon_status",
                transformation=FieldMappingTransformation(
                    {
                        "State": "State",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="sysmon_status")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for webserver)
                identifier="ocsf_field_mappings_webserver",
                transformation=FieldMappingTransformation(
                    {
                        "cs-uri-query": "http_request.url.query_string",
                        "cs-method": "http_request.http_method",
                        "sc-status": "http_response.code",
                        "cs-user-agent": "http_request.user_agent",
                        "cs-referer": "http_request.referrer",
                        "cs-uri-stem": "http_request.url.path",
                        "cs-host": "http_request.url.hostname",
                        "cs-username": "actor.user.name",
                        "cs-content-type": "http_request.http_headers.value",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="webserver")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for wmi_event)
                identifier="ocsf_field_mappings_wmi_event",
                transformation=FieldMappingTransformation(
                    {
                        "EventID": "metadata.event_code",
                        "Destination": "Destination",
                    }
                ),
                rule_conditions=[LogsourceCondition(category="wmi_event")],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for windows security, eventid 4728)
                identifier="ocsf_field_mappings_windows_security_4728",
                transformation=FieldMappingTransformation(
                    {
                        "EventID": "metadata.event_code",
                        "MemberName": "user.name",
                        "MemberSid": "user.uid",
                        "TargetUserName": "group.name",
                        "TargetDomainName": "group.domain",
                        "TargetSid": "group.uid",
                        "SubjectUserSid": "actor.user.sid",
                        "SubjectUserName": "actor.user.name",
                        "SubjectDomainName": "actor.user.domain",
                        "SubjectLogonId": "actor.session.uid",
                        "PrivilegeList": "unmapped.PrivilegeList",
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="windows"),
                    LogsourceCondition(service="security"),
                    RuleContainsFieldCondition(field="EventID"),
                    RuleContainsDetectionItemCondition(field="EventID", value=4728),
                ],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for windows security)
                identifier="ocsf_field_mappings_windows_security",
                transformation=FieldMappingTransformation(
                    {
                        "ParentProcessId": "unmapped.ParentProcessId",
                        "ClientProcessId": "unmapped.ClientProcessId",
                        "AccessList": "AccessList",
                        "AccessMask": "AccessMask",
                        "AllowedToDelegateTo": "AllowedToDelegateTo",
                        "Application": "Application",
                        "AttributeLDAPDisplayName": "AttributeLDAPDisplayName",
                        "AttributeValue": "AttributeValue",
                        "AuditPolicyChanges": "AuditPolicyChanges",
                        "AuditSourceName": "AuditSourceName",
                        "AuthenticationPackageName": "AuthenticationPackageName",
                        "CertThumbprint": "CertThumbprint",
                        "DestAddress": "dst_endpoint.ip",
                        "Destination": "Destination",
                        "DestPort": "dst_endpoint.port",
                        "EventID": "metadata.event_code",
                        "FilterName": "FilterName",
                        "FilterOrigin": "FilterOrigin",
                        "ImpersonationLevel": "ImpersonationLevel",
                        "IpAddress": "src_endpoint.ip",
                        "IpPort": "src_endpoint.port",
                        "KeyLength": "KeyLength",
                        "Keywords": "Keywords",
                        "LayerRTID": "LayerRTID",
                        "LogonProcessName": "LogonProcessName",
                        "LogonType": "logon_type_id",
                        "NewTargetUserName": "NewTargetUserName",
                        "NewTemplateContent": "NewTemplateContent",
                        "NewUacValue": "NewUacValue",
                        "NewValue": "NewValue",
                        "ObjectClass": "ObjectClass",
                        "ObjectName": "ObjectName",
                        "ObjectServer": "ObjectServer",
                        "ObjectType": "ObjectType",
                        "ObjectValueName": "ObjectValueName",
                        "OldUacValue": "OldUacValue",
                        "param1": "param1",
                        "PrivilegeList": "PrivilegeList",
                        "ProcessName": "ProcessName",
                        "Properties": "Properties",
                        "Provider_Name": "metadata.log_provider",
                        "ProviderContextName": "ProviderContextName",
                        "RelativeTargetName": "RelativeTargetName",
                        "SamAccountName": "SamAccountName",
                        "Service": "Service",
                        "ServiceFileName": "win_service.cmd_line",
                        "ServiceName": "win_service.name",
                        "ServicePrincipalNames": "ServicePrincipalNames",
                        "ServiceStartType": "unmapped.ServiceStartType",
                        "ServiceType": "unmapped.ServiceType",
                        "ShareName": "ShareName",
                        "SidHistory": "SidHistory",
                        "SourceAddress": "src_endpoint.ip",
                        "SourcePort": "src_endpoint.port",
                        "Status": "Status",
                        "SubcategoryGuid": "SubcategoryGuid",
                        "SubjectDomainName": "SubjectDomainName",
                        "SubjectLogonId": "SubjectLogonId",
                        "SubjectUserName": "SubjectUserName",
                        "SubjectUserSid": "SubjectUserSid",
                        "TargetName": "TargetName",
                        "TargetOutboundUserName": "TargetOutboundUserName",
                        "TargetServerName": "TargetServerName",
                        "TargetUserName": "user.name",
                        "TargetUserSid": "TargetUserSid",
                        "TaskContent": "TaskContent",
                        "TaskContentNew": "TaskContentNew",
                        "TaskName": "TaskName",
                        "TemplateContent": "TemplateContent",
                        "TicketEncryptionType": "TicketEncryptionType",
                        "TicketOptions": "TicketOptions",
                        "Workstation": "Workstation",
                        "WorkstationName": "src_endpoint.name",
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="windows"),
                    LogsourceCondition(service="security"),
                ],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for windows system, eventid 7045)
                identifier="ocsf_field_mappings_windows_system_7045",
                transformation=FieldMappingTransformation(
                    {
                        "EventID": "metadata.event_code",
                        "ImagePath": "win_service.cmd_line",
                        "ServiceName": "win_service.name",
                        "AccountName": "unmapped.service_account_name",
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="windows"),
                    LogsourceCondition(service="system"),
                    RuleContainsFieldCondition(field="EventID"),
                    RuleContainsDetectionItemCondition(field="EventID", value=7045),
                ],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for windows system)
                identifier="ocsf_field_mappings_windows_system",
                transformation=FieldMappingTransformation(
                    {
                        "AccountName": "unmapped.AccountName",
                        "Caption": "unmapped.Caption",
                        "Channel": "unmapped.Channel",
                        "Description": "unmapped.Description",
                        "DeviceName": "unmapped.DeviceName",
                        "EventID": "metadata.event_code",
                        "HiveName": "unmapped.HiveName",
                        "ImagePath": "unmapped.ImagePath",
                        "Level": "unmapped.Level",
                        "Origin": "unmapped.Origin",
                        "param1": "unmapped.param1",
                        "param2": "unmapped.param2",
                        "param3": "unmapped.param3",
                        "ProcessId": "unmapped.ProcessId",
                        "Provider_Name": "metadata.log_provider",
                        "ServiceName": "unmapped.ServiceName",
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="windows"),
                    LogsourceCondition(service="system"),
                ],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for Zeek dns
                identifier="ocsf_field_mappings_zeek_dns",
                transformation=FieldMappingTransformation(
                    {
                        "query": "query.hostname",
                        "qtype_name": "query.type",
                        "answers": "answers.rdata",
                        "id.orig_h": "src_endpoint.ip",
                        "id.orig_p": "src_endpoint.port",
                        "id.resp_h": "dst_endpoint.ip",
                        "id.resp_p": "dst_endpoint.port",
                        "Z": "unmapped.Z",
                        "rejected": "unmapped.rejected",
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="zeek"),
                    LogsourceCondition(service="dns"),
                ],
            )
        ]
        + [
            ProcessingItem(  # Field mappings for Zeek http
                identifier="ocsf_field_mappings_zeek_http",
                transformation=FieldMappingTransformation(
                    {
                        "method": "http_request.http_method",
                        "host": "http_request.url.hostname",
                        "uri": "http_request.url.path",
                        "user_agent": "http_request.user_agent",
                        "status_code": "http_response.code",
                        "request_body_len": "http_request.body_length",
                        "id.orig_h": "src_endpoint.ip",
                        "id.orig_p": "src_endpoint.port",
                        "id.resp_h": "dst_endpoint.ip",
                        "id.resp_p": "dst_endpoint.port",
                        "client_header_names": "unmapped.client_header_names",
                        "resp_mime_types": "unmapped.resp_mime_types",
                    }
                ),
                rule_conditions=[
                    LogsourceCondition(product="zeek"),
                    LogsourceCondition(service="http"),
                ],
            )
        ]
        # Convert EventID aka metadata.event_code to str
        + [
            ProcessingItem(
                identifier="ocsf_change_field_mapping_to_str",
                transformation=ConvertTypeTransformation("str"),
                field_name_conditions=[IncludeFieldCondition(fields=["metadata.event_code"])],
            )
        ]
        + ocsf_integrity_items(),
    )
