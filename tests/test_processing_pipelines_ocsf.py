import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError


def test_ocsf_application(backend, application_sigma_rule):
    assert backend.convert(application_sigma_rule) == [
        'class_name="Application Lifecycle" and category_uid=6 and unmapped.objectRef.namespace="Test" and unmapped.objectRef.subresource="Test" and unmapped.objectRef.resource="Test" and metadata.log_name="Test" and unmapped.InterfaceUuid="Test" and unmapped.OpNum="Test" and unmapped.apiGroup="Test" and unmapped.capabilities="Test" and unmapped.verb="Test" and metadata.event_code="Test" and unmapped.logtype="Test" and unmapped.hostPath="Test"'
    ]


def test_ocsf_antivirus(backend, antivirus_sigma_rule):
    assert backend.convert(antivirus_sigma_rule) == [
        'class_name="Detection Finding" and category_uid=2 and evidences.file.name="test.exe" and finding_info.analytic.name="Test Signature"'
    ]


def test_ocsf_create_remote_thread(backend, create_remote_thread_sigma_rule):
    assert backend.convert(create_remote_thread_sigma_rule) == [
        'type_uid=100704 and device.os.type_id=100 and actor.process.file.path="test.exe" and actor.process.parent_process.file.path="TestSourceParentImage" and module.function_name="TestStartFunction" and module.start_address="TestStartAddress" and actor.process.cmd_line="TestSourceCommandLine" and module.file.path="TestStartModule" and process.file.path="TestTargetImage"'
    ]


def test_ocsf_create_stream_hash(backend, create_stream_hash_sigma_rule):
    assert backend.convert(create_stream_hash_sigma_rule) == [
        'type_uid=100103 and device.os.type_id=100 and unmapped.Contents="TestContent" and file.hashes.value="68b329da9893e34099c7d8ad5cb9c940" and actor.process.file.path="test.exe" and file.path="test.txt"'
    ]


def test_ocsf_dns(backend, dns_sigma_rule):
    assert backend.convert(dns_sigma_rule) == [
        'class_name="DNS Activity" and answers.rdata="1.1.1.1" and query.type="A" and query.hostname="gist.github.com"'
    ]


def test_ocsf_dns_query(backend, dns_query_sigma_rule):
    assert backend.convert(dns_query_sigma_rule) == [
        'class_name="DNS Activity" and device.os.type_id=100 and query.hostname="gist.github.com" and actor.process.file.path="test.exe"'
    ]


def test_ocsf_driver_load(backend, driver_load_sigma_rule):
    assert backend.convert(driver_load_sigma_rule) == [
        'type_uid=100201 and device.os.type_id=100 and driver.file.path="test.exe" and (driver.file.hashes.value in ("68b329da9893e34099c7d8ad5cb9c940", "adc83b19e793491b1c6ea0fd8b46cd9f32e592fc"))'
    ]


def test_ocsf_firewall(backend, firewall_sigma_rule):
    assert backend.convert(firewall_sigma_rule) == [
        'class_name="Network Activity" and unmapped.action="allow" and unmapped.blocked=0 and dst_endpoint.port=80'
    ]


def test_ocsf_file_access(backend, file_access_sigma_rule):
    assert backend.convert(file_access_sigma_rule) == [
        'type_uid=100114 and device.os.type_id=100 and actor.process.file.path="Test" and file.path="test.exe"'
    ]


def test_ocsf_file_change(backend, file_change_sigma_rule):
    assert backend.convert(file_change_sigma_rule) == [
        'type_uid=100103 and device.os.type_id=100 and file.path="test"'
    ]


def test_ocsf_file_delete(backend, file_delete_sigma_rule):
    assert backend.convert(file_delete_sigma_rule) == [
        'type_uid=100104 and device.os.type_id=100 and (actor.user.name="test" or actor.user.domain="test") and actor.process.file.path="test" and file.path="test"'
    ]


def test_ocsf_file_event(backend, file_event_sigma_rule):
    assert backend.convert(file_event_sigma_rule) == [
        'type_uid=100101 and device.os.type_id=100 and file.path="test.exe" and actor.process.file.path endswith "\\powershell.exe" and actor.process.parent_process.file.path endswith "\\explorer.exe" and actor.process.cmd_line="test.exe /foo /bar"'
    ]


def test_ocsf_file_executable_detected(backend, file_executable_detected_sigma_rule):
    assert backend.convert(file_executable_detected_sigma_rule) == [
        'type_uid=100101 and device.os.type_id=100 and file.path="test.exe"'
    ]


def test_ocsf_file_rename(backend, file_rename_detected_sigma_rule):
    assert backend.convert(file_rename_detected_sigma_rule) == [
        'type_uid=100105 and device.os.type_id=100 and file.path="test.exe" and file_result.path="test-new.exe"'
    ]


# ToDo Check here
def test_ocsf_image_load(backend, image_load_sigma_rule):
    assert backend.convert(image_load_sigma_rule) == [
        'class_name="Process Activity" and device.os.type_id=100 and not module.file.path is null and process.file.path="test.exe" and module.file.path="test.dll" and unmapped.Signed="false" and module.file.hashes.value contains "AABB" and module.file.internal_name="test.dll"'
    ]


def test_ocsf_network_connect(backend, network_connection_sigma_rule):
    assert backend.convert(network_connection_sigma_rule) == [
        (
            'type_uid=400101 and device.os.type_id=100 and unmapped.Initiated="true" and dst_endpoint.ip="1.2.3.4" '
            'and connection_info.protocol_name="tcp" and actor.process.file.path="test.exe" '
            'and actor.process.parent_process.file.path="parent.exe" '
            'and actor.process.cmd_line="test.exe foo bar" and unmapped.SourceIsIpv6="false"'
        )
    ]


def test_ocsf_process_access(backend, process_access_sigma_rule):
    assert backend.convert(process_access_sigma_rule) == [
        'type_uid=100703 and device.os.type_id=100 and actor.process.file.path="source.exe" and process.file.path="test.exe" and unmapped.GrantedAccess="0x1010"'
    ]


def test_ocsf_process_creation(backend, process_creation_sigma_rule):
    assert backend.convert(process_creation_sigma_rule) == [
        'type_uid=100701 and device.os.type_id=100 and process.cmd_line="test.exe foo bar" and process.file.path endswith "\\test.exe" and process.file.hashes.value contains "8C8B6E5D" and (process.integrity="High" or process.integrity_id=4)'
    ]


@pytest.mark.parametrize(
    "value,integrity,integrity_id",
    [
        ("System", "System", 5),
        ("high", "High", 4),
        ("S-1-16-8192", "Medium", 3),
        ("Untrusted", "Untrusted", 1),
    ],
)
def test_ocsf_integrity_level(backend, value, integrity, integrity_id):
    rule = SigmaCollection.from_yaml(f"""
        title: Integrity Level Test
        status: test
        logsource:
            category: process_creation
        detection:
            sel:
                IntegrityLevel: '{value}'
            condition: sel
    """)
    assert backend.convert(rule) == [
        f'type_uid=100701 and (process.integrity="{integrity}" or process.integrity_id={integrity_id})'
    ]


def test_ocsf_integrity_level_file_event(backend):
    rule = SigmaCollection.from_yaml("""
        title: Integrity Level Test
        status: test
        logsource:
            category: file_event
        detection:
            sel:
                IntegrityLevel: System
            condition: sel
    """)
    assert backend.convert(rule) == [
        'type_uid=100101 and (actor.process.integrity="System" or actor.process.integrity_id=5)'
    ]


def test_ocsf_integrity_level_unknown(backend):
    rule = SigmaCollection.from_yaml("""
        title: Integrity Level Test
        status: test
        logsource:
            category: process_creation
        detection:
            sel:
                IntegrityLevel: AppContainer
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="Integrity level"):
        backend.convert(rule)


def test_ocsf_process_tampering(backend, process_tampering_sigma_rule):
    assert backend.convert(process_tampering_sigma_rule) == [
        'type_uid=100704 and device.os.type_id=100 and process.file.path="test.exe"'
    ]


def test_ocsf_process_termination(backend, process_termination_sigma_rule):
    assert backend.convert(process_termination_sigma_rule) == [
        'type_uid=100702 and device.os.type_id=100 and process.file.path="test.exe"'
    ]


def test_ocsf_raw_access_thread(backend, raw_access_thread_sigma_rule):
    # No OCSF class for raw access threads: the rule would match arbitrary events
    with pytest.raises(SigmaTransformationError, match="category"):
        backend.convert(raw_access_thread_sigma_rule)


@pytest.mark.parametrize("category", ["database", "pipe_created", "wmi_event"])
def test_ocsf_unsupported_category(backend, category):
    rule = SigmaCollection.from_yaml(f"""
        title: Unsupported Category Test
        status: test
        logsource:
            category: {category}
        detection:
            keywords:
                - drop
            condition: keywords
    """)
    with pytest.raises(SigmaTransformationError, match="category"):
        backend.convert(rule)


def test_ocsf_rule_without_category(backend):
    rule = SigmaCollection.from_yaml("""
        title: Service Test
        status: test
        logsource:
            product: windows
            service: security
        detection:
            sel:
                EventID: 4624
            condition: sel
    """)
    assert backend.convert(rule) == [
        'type_uid=3002001 and device.os.type_id=100 and metadata.event_code="4624"'
    ]


@pytest.mark.parametrize(
    "value,expected",
    [
        (
            "User|contains: AUTHORI",
            '(process.user.name contains "AUTHORI" or process.user.domain contains "AUTHORI")',
        ),
        (
            "User|endswith: '\\\\SYSTEM'",
            '(process.user.name="SYSTEM" or process.user.domain="SYSTEM")',
        ),
        (
            "User|startswith: 'NT AUTHORITY\\\\'",
            '(process.user.name="NT AUTHORITY" or process.user.domain="NT AUTHORITY")',
        ),
        (
            "ParentUser|contains: AUTHORI",
            (
                '(process.parent_process.user.name contains "AUTHORI" or '
                'process.parent_process.user.domain contains "AUTHORI")'
            ),
        ),
    ],
)
def test_ocsf_process_creation_user(backend, value, expected):
    rule = SigmaCollection.from_yaml(f"""
        title: User Test
        status: test
        logsource:
            category: process_creation
        detection:
            sel:
                {value}
            condition: sel
    """)
    assert backend.convert(rule) == ["type_uid=100701 and " + expected]


def test_ocsf_user_with_domain_fails(backend):
    rule = SigmaCollection.from_yaml("""
        title: User Test
        status: test
        logsource:
            category: process_creation
        detection:
            sel:
                User: 'NT AUTHORITY\\SYSTEM'
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="domain"):
        backend.convert(rule)


def test_ocsf_registry_add(backend, registry_add_sigma_rule):
    assert backend.convert(registry_add_sigma_rule) == [
        'type_uid=20100101 and device.os.type_id=100 and reg_key.path="test.exe"'
    ]


def test_ocsf_registry_delete(backend, registry_delete_sigma_rule):
    assert backend.convert(registry_delete_sigma_rule) == [
        'type_uid=20100104 and device.os.type_id=100 and reg_key.path="test.exe"'
    ]


def test_ocsf_registry_event(backend, registry_event_sigma_rule):
    assert backend.convert(registry_event_sigma_rule) == [
        '(class_name in ("Registry Key Activity", "Registry Value Activity")) and device.os.type_id=100 and (reg_key.path="HKLM\\Software\\Test" or reg_value.path="HKLM\\Software" and reg_value.name="Test") and actor.process.file.path="test.exe"'
    ]


@pytest.mark.parametrize(
    "category,condition",
    [
        ("registry_delete", "type_uid=20100104"),
        ("registry_rename", "type_uid=20100105"),
        ("registry_set", "type_uid=20100202"),
    ],
)
def test_ocsf_registry_image(backend, category, condition):
    # Image is the process that performed the registry activity: actor.process
    rule = SigmaCollection.from_yaml(f"""
        title: Registry Image Test
        status: test
        logsource:
            category: {category}
        detection:
            sel:
                Image|endswith: reg.exe
            condition: sel
    """)
    assert backend.convert(rule) == [f'{condition} and actor.process.file.path endswith "reg.exe"']


def test_ocsf_registry_rename(backend, registry_rename_sigma_rule):
    assert backend.convert(registry_rename_sigma_rule) == [
        'type_uid=20100105 and device.os.type_id=100 and reg_key.path="test.exe"'
    ]


def test_ocsf_registry_set(backend, registry_set_sigma_rule):
    assert backend.convert(registry_set_sigma_rule) == [
        'type_uid=20100202 and device.os.type_id=100 and reg_value.path="test.exe" and reg_value.data="DWORD (0x00000001)"'
    ]


@pytest.mark.parametrize("product,type_id", [("windows", 100), ("linux", 200), ("macos", 300)])
def test_ocsf_os_condition(backend, product, type_id):
    rule = SigmaCollection.from_yaml(f"""
        title: OS Test
        status: test
        logsource:
            category: process_creation
            product: {product}
        detection:
            sel:
                CommandLine: test
            condition: sel
    """)
    assert backend.convert(rule) == [
        f'type_uid=100701 and device.os.type_id={type_id} and process.cmd_line="test"'
    ]


def test_ocsf_no_os_condition_without_product(backend):
    rule = SigmaCollection.from_yaml("""
        title: OS Test
        status: test
        logsource:
            category: process_creation
        detection:
            sel:
                CommandLine: test
            condition: sel
    """)
    assert backend.convert(rule) == ['type_uid=100701 and process.cmd_line="test"']


@pytest.mark.parametrize(
    "value,expected",
    [
        # value name
        (
            r"TargetObject|endswith: '\Shell'",
            'reg_value.name="Shell"',
        ),
        # key path, the value name is in a separate field
        (
            r"TargetObject|contains: '\CurrentVersion\Run\'",
            '(reg_value.path in ("*\\CurrentVersion\\Run\\*", "*\\CurrentVersion\\Run"))',
        ),
        # full path of a value
        (
            r"TargetObject: 'HKLM\Software\Test\Value'",
            'reg_value.path="HKLM\\Software\\Test" and reg_value.name="Value"',
        ),
        # no backslash: path or name
        (
            "TargetObject|contains: 'Winlogon'",
            '(reg_value.path contains "Winlogon" or reg_value.name contains "Winlogon")',
        ),
    ],
)
def test_ocsf_registry_set_target_object(backend, value, expected):
    rule = SigmaCollection.from_yaml(f"""
        title: Registry Value Test
        status: test
        logsource:
            category: registry_set
        detection:
            sel:
                {value}
            condition: sel
    """)
    assert backend.convert(rule) == ["type_uid=20100202 and " + expected]


def test_ocsf_registry_target_object_null_fails(backend):
    rule = SigmaCollection.from_yaml("""
        title: Registry Value Test
        status: test
        logsource:
            category: registry_set
        detection:
            sel:
                TargetObject: null
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="TargetObject"):
        backend.convert(rule)


def test_ocsf_sysmon_error(backend, sysmon_error_sigma_rule):
    assert backend.convert(sysmon_error_sigma_rule) == [
        'type_uid=600801 and device.os.type_id=100 and message="a error is here"'
    ]


def test_ocsf_ps_script(backend, ps_script_sigma_rule):
    assert backend.convert(ps_script_sigma_rule) == [
        'type_uid=100901 and script.script_content.value="Test" and script.file.path="Test"'
    ]


def test_ocsf_ps_module(backend, ps_module_sigma_rule):
    assert backend.convert(ps_module_sigma_rule) == [
        'type_uid=100901 and unmapped.context_info="Test" and script.script_content.value="Test"'
    ]


def test_ocsf_zeek_dns(backend):
    rule = SigmaCollection.from_yaml("""
        title: Zeek DNS Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                query|endswith: '.onion.ca'
                qtype_name: A
                answers: 1.1.1.1
                id.orig_h: 10.0.0.1
                id.resp_p: 53
            filter:
                rejected: 'true'
            condition: sel and not filter
    """)
    assert backend.convert(rule) == [
        'class_name="DNS Activity" and query.hostname endswith ".onion.ca" and query.type="A" and answers.rdata="1.1.1.1" and src_endpoint.ip="10.0.0.1" and dst_endpoint.port=53 and not status_id=2'
    ]


@pytest.mark.parametrize("value", ["true", "T", "yes: true"])
def test_ocsf_zeek_dns_rejected_boolean(backend, value):
    detection = "rejected: true" if value == "yes: true" else f"rejected: '{value}'"
    rule = SigmaCollection.from_yaml(f"""
        title: Zeek DNS Boolean Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                {detection}
            condition: sel
    """)
    assert backend.convert(rule) == ['class_name="DNS Activity" and status_id=2']


def test_ocsf_zeek_dns_rejected_number_fails(backend):
    rule = SigmaCollection.from_yaml("""
        title: Zeek DNS Boolean Number Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                rejected: 1
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="no OCSF equivalent"):
        backend.convert(rule)


def test_ocsf_zeek_dns_rcode_and_ids(backend):
    rule = SigmaCollection.from_yaml("""
        title: Zeek DNS Rcode Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                rcode_name: SERVFAIL
                trans_id: 4242
                uid: CHhAvVGS1DHFjwGM9
            condition: sel
    """)
    assert backend.convert(rule) == [
        'class_name="DNS Activity" and rcode_id=2 and (transaction_id=4242 or query.packet_uid=4242) and (connection_info.uid="CHhAvVGS1DHFjwGM9" or metadata.uid="CHhAvVGS1DHFjwGM9")'
    ]


@pytest.mark.parametrize(
    "detection, expected",
    [
        ("trans_id|exists: true", "(exists(transaction_id) or exists(query.packet_uid))"),
        ("trans_id|exists: false", "notexists(transaction_id) and notexists(query.packet_uid)"),
        ("uid|exists: false", "notexists(connection_info.uid) and notexists(metadata.uid)"),
        ("trans_id: null", "transaction_id is null and query.packet_uid is null"),
        ("trans_id|neq: null", "(not transaction_id is null or not query.packet_uid is null)"),
        ("trans_id|neq: 1", "not transaction_id=1 and not query.packet_uid=1"),
        (
            "trans_id: [null, 1]",
            "(transaction_id is null and query.packet_uid is null or transaction_id=1 or query.packet_uid=1)",
        ),
        (
            "uid: [null, abc]",
            '(connection_info.uid is null and metadata.uid is null or connection_info.uid="abc" or metadata.uid="abc")',
        ),
        (
            "trans_id|neq: [null, 1]",
            "(not transaction_id is null or not query.packet_uid is null) and not transaction_id=1 and not query.packet_uid=1",
        ),
    ],
)
def test_ocsf_zeek_dns_alternative_target_fields(backend, detection, expected):
    rule = SigmaCollection.from_yaml(f"""
        title: Zeek DNS Alternative Fields Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                {detection}
            condition: sel
    """)
    assert backend.convert(rule) == [f'class_name="DNS Activity" and {expected}']


def test_ocsf_zeek_dns_unknown_rcode_name_fails(backend):
    rule = SigmaCollection.from_yaml("""
        title: Zeek DNS Unknown Rcode Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                rcode_name: NX*
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="no OCSF equivalent"):
        backend.convert(rule)


def test_ocsf_zeek_dns_z_bit_fails(backend):
    rule = SigmaCollection.from_yaml("""
        title: Zeek DNS Z Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                Z: 0
            condition: not sel
    """)
    with pytest.raises(SigmaTransformationError, match="Z bit"):
        backend.convert(rule)


def test_ocsf_zeek_dns_unmapped_field_fails(backend):
    rule = SigmaCollection.from_yaml("""
        title: Zeek DNS Unmapped Field Test
        status: test
        logsource:
            product: zeek
            service: dns
        detection:
            sel:
                icann_tld: com
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="isn't mapped"):
        backend.convert(rule)


@pytest.mark.parametrize("service", ["conn", "http", "smb_files", "x509"])
def test_ocsf_zeek_unsupported_service(backend, service):
    rule = SigmaCollection.from_yaml(f"""
        title: Zeek Unsupported Service Test
        status: test
        logsource:
            product: zeek
            service: {service}
        detection:
            sel:
                uid: test
            condition: sel
    """)
    with pytest.raises(SigmaTransformationError, match="service"):
        backend.convert(rule)
