# Synthetic identities for the disposable, network-isolated Compose fixture.
use strict;
use warnings;
use App::Netdisco;
use Dancer ':script';
use Dancer::Plugin::DBIC 'schema';
use POSIX qw(strftime);
die "unexpected fixture" unless ($ENV{NETDISCO_DB_HOST} // '') eq 'postgres'
  and $App::Netdisco::VERSION eq '2.117002';
my $db = schema('netdisco');
my $users = $db->resultset('User');
for my $name (qw/adminread queue import field user/) {
    $users->create({
        username => "mcp-$name", token => "mcp-$name-fixture-only-key",
        token_from => time, token_no_expire => 1, token_auth_only => 1,
        admin => ($name eq 'field' ? 0 : 1), port_control => ($name eq 'field' ? 1 : 0),
    });
}
$users->create({username => 'sensor', token_auth_only => 1, admin => 0, port_control => 0});

# Supplement the pinned SDK's fixture with distinct rows for all 35
# gateway reports. Never rely on an unpublished sibling checkout.
my ($a, $b) = qw/192.0.2.10 192.0.2.11/;
my $now = strftime('%Y-%m-%d %H:%M:%S', gmtime);
$db->resultset('Device')->search({ip => $b})->update({dns => 'old-switch-b.invalid'});
for my $ip ($a, $b) {
    $db->resultset('DeviceIp')->update_or_create({
        ip => $ip, alias => '10.89.50.1', subnet => '10.89.50.0/24',
        port => 'Gi1/0/1', dns => undef,
    });
}
$db->resultset('Subnet')->update_or_create({
    net => '198.51.100.0/24', last_discover => $now,
});
for my $vlan (
    [$b, 100, 'other-name'], [$b, 200, 'native-b'],
    [$a, 300, 'uplink-only'], [$a, 500, 'no-ports'],
) {
    $db->resultset('DeviceVlan')->update_or_create({
        ip => $vlan->[0], vlan => $vlan->[1], description => $vlan->[2], last_discover => $now,
    });
}
my $ports = $db->resultset('DevicePort');
# A known peer excludes an access port from the multiple-node report.
# Use a separate interface with an attributable, undiscovered peer.
$ports->update_or_create({
    ip => $a, port => 'Gi1/0/4', name => 'discovered-peer',
    up => 'up', up_admin => 'up', type => 'ethernetCsmacd', is_uplink => 0,
    remote_id => 'fixture-endpoint', remote_type => 'fixture-sensor',
    remote_ip => '192.0.2.20', remote_port => 'eth0',
});
$db->resultset('DevicePortProperties')->update_or_create({
    ip => $a, port => 'Gi1/0/4', ifindex => 104, remote_is_wap => 0,
});
$ports->search({ip => $b, port => 'Gi1/0/1'})->update({stp => 'blocking'});
$ports->update_or_create({
    ip => $b, port => 'Gi1/0/3', up => 'down', up_admin => 'down',
    name => 'disabled', type => 'ethernetCsmacd',
});
$db->resultset('DevicePortProperties')->update_or_create({
    ip => $b, port => 'Gi1/0/3', error_disable_cause => 'loopback',
});
for my $membership (
    [$a, 'Gi1/0/2', 300, 0], [$b, 'Gi1/0/1', 100, 0], [$b, 'Gi1/0/1', 200, 1],
) {
    my ($ip, $port, $vlan, $native) = @$membership;
    $db->resultset('DevicePortVlan')->update_or_create({
        ip => $ip, port => $port, vlan => $vlan, native => $native,
        egress_tag => ($native ? 0 : 1), vlantype => 'static', last_discover => $now,
    });
}
$db->resultset('Manufacturer')->update_or_create({
    base => '02:00:00', company => 'Synthetic Devices', abbrev => 'Fixture', bits => 24,
    first => '02:00:00:00:00:00', last => '02:00:00:ff:ff:ff',
    range => '[2199023255552,2199040032768)',
});
my $mac = '02:00:00:00:00:04';
$db->resultset('Node')->update_or_create({
    mac => $mac, switch => $a, port => 'Gi1/0/1', vlan => '100', active => 1,
    oui => '02:00:00', time_first => $now, time_recent => $now, time_last => $now,
});
for my $suffix (4, 5) {
    $db->resultset('NodeIp')->update_or_create({
        mac => $mac, ip => "198.51.100.$suffix", vrf => '', active => 1,
        time_first => $now, time_last => $now,
    });
}
$db->resultset('Statistics')->search({})->update({
    device_ip_count => 4, device_port_count => 7, device_port_up_count => 6, ip_table_count => 4,
    ip_active_count => 3, node_table_count => 4, node_active_count => 3,
});
