# Disposable Netdisco 2.117002 fixture only. Run one process per scenario.
# The actual plugins see three unknown neighbours, all under TEST-NET-1.
use strict;
use warnings;
use App::Netdisco;
use Dancer ':script';
use Dancer::Plugin::DBIC 'schema';
use App::Netdisco::Backend::Job;
use App::Netdisco::JobQueue qw/jq_lock jq_complete/;
use App::Netdisco::Transport::SNMP;

{
    package FixtureRunner;
    use Moo;
    with 'App::Netdisco::Worker::Runner';
}
{
    package FixtureDevice;
    sub has_topo { 1 }
    sub interfaces { +{ 1 => 'Gi1/0/2' } }
    sub c_if { +{ 1 => 1 } }
    sub c_ip { +{ 1 => '192.0.2.31' } }
    sub c_id { +{ 1 => 'fixture-peer' } }
    sub c_port { +{ 1 => 'Gi1/0/2' } }
    sub c_cap { +{} }
    sub c_platform { +{} }
    sub docs_if_cmts_cm_status_inet_address { +{ 1 => '192.0.2.32' } }
    sub ospf_peers { +{ 1 => '192.0.2.33' } }
    sub ospf_peer_id { +{} }
    sub isis_peers { +{} }
    sub bgp_peer_addr { +{} }
    sub eigrp_peers { +{} }
}

my $mode = shift // '';
die "unexpected test mode\n" unless $mode eq 'control' or $mode eq 'strict';
die "wrong fixture\n" unless ($ENV{NETDISCO_DB_HOST} // '') eq 'postgres'
  and $App::Netdisco::VERSION eq '2.117002';
my $ip = '192.0.2.10';
my $db = schema('netdisco');
my $queue = $db->resultset('Admin');
my $rows = $queue->search({device => $ip, action => 'discover', status => 'queued'});
die "expected one submitted job\n" unless $rows->count == 1 && $queue->count == 1;
my $job = App::Netdisco::Backend::Job->new({ $rows->first->get_columns });
# Only run the check and neighbour plugins. No scheduler, real device or SNMP.
set worker_plugins => [qw/Discover Discover::Neighbors Discover::NextHopNeighbors Discover::Neighbors::DOCSIS/];
set extra_worker_plugins => [];
set enable_python_worklets => 0;
set discover_neighbors => 1;
set queue_neighbors => 1;
set discover_routed_neighbors => 1;
set ignore_layers => [$ip]; # include routed neighbours on the synthetic switch
set discover_only => ($mode eq 'strict' ? [$ip] : []);
set device_auth => [{community => 'fixture-only'}];
setting('workers')->{BACKEND} = 'fixture';
vars->{tenant} = 'netdisco';
my $reads = 0;
no warnings 'redefine';
local *App::Netdisco::Transport::SNMP::reader_for = sub {
    my ($class, $device) = @_;
    die "unexpected target\n" unless $device->ip eq $ip;
    ++$reads;
    return bless {}, 'FixtureDevice';
};

# Roll back the positive control so the same MCP submission can be evaluated
# with the restrictive ACL in a fresh, independent worker process.
$db->txn_begin;
die "claim failed\n" unless jq_lock($job);
$job->started(scalar localtime);
FixtureRunner->new->run($job);
die "worker failed: ".$job->log."\n" unless $job->status eq 'info' && $reads >= 3;
my @others = sort $queue->search({device => {'!=' => $ip}})->get_column('device')->all;
if ($mode eq 'control') {
    die "missing control records: @others\n" unless "@others" eq "192.0.2.31 192.0.2.32 192.0.2.33";
    $db->txn_rollback;
    print "Control would enqueue all three synthetic peers. Rolling back.\n";
} else {
    die "unexpected peer jobs: @others\n" if @others || $queue->count != 1;
    $job->finished(scalar localtime);
    die "cannot journal outcome\n" unless jq_complete($job);
    $db->txn_commit;
    print "Restricted discovery processed one device and queued no peer jobs.\n";
}
