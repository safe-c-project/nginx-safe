#!/usr/bin/perl
# One-off port step (kept for the record): after each "x = trak->out[...].buf;" that the
# code then uses without a check, add the null check Safe C asks for.
use strict;
my @l = <>;
my $ret = "";
for (my $i = 0; $i < @l; $i++) {
    if ($l[$i] =~ /^static (void|ngx_int_t|size_t)\s*$/ || $l[$i] =~ /^(void|ngx_int_t)\s*$/) { $ret = $1; }
    print $l[$i];
    if ($l[$i] =~ /^(\s+)(\w+) = trak->out\[(NGX_HTTP_MP4_\w+)\]\.buf;\s*$/) {
        my ($ind, $v) = ($1, $2);
        my $next = join("", @l[$i+1 .. $i+2]);
        next if $next =~ /if \(\Q$v\E == NULL\)/ || $next =~ /if \(\Q$v\E\)/;
        my $r = $ret eq "void" ? "return;" : "return NGX_ERROR;";
        print "\n${ind}if ($v == NULL) {\n${ind}    $r\n${ind}}\n";
    }
}
