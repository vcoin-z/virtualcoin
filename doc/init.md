Sample init scripts and service configuration for virtualcoind
==========================================================

Sample scripts and configuration files for systemd, Upstart and OpenRC
can be found in the contrib/init folder.

    contrib/init/virtualcoind.service:    systemd service unit configuration
    contrib/init/virtualcoind.openrc:     OpenRC compatible SysV style init script
    contrib/init/virtualcoind.openrcconf: OpenRC conf.d file
    contrib/init/virtualcoind.conf:       Upstart service configuration file
    contrib/init/virtualcoind.init:       CentOS compatible SysV style init script

Service User
---------------------------------

All three Linux startup configurations assume the existence of a "virtualcoin" user
and group.  They must be created before attempting to use these scripts.
The macOS configuration assumes virtualcoind will be set up for the current user.

Configuration
---------------------------------

Running virtualcoind as a daemon does not require any manual configuration. You may
set the `rpcauth` setting in the `virtualcoin.conf` configuration file to override
the default behaviour of using a special cookie for authentication.

This password does not have to be remembered or typed as it is mostly used
as a fixed token that virtualcoind and client programs read from the configuration
file, however it is recommended that a strong and secure password be used
as this password is security critical to securing the wallet should the
wallet be enabled.

If virtualcoind is run with the "-server" flag (set by default), and no rpcpassword is set,
it will use a special cookie file for authentication. The cookie is generated with random
content when the daemon starts, and deleted when it exits. Read access to this file
controls who can access it through RPC.

By default the cookie is stored in the data directory, but its location can be
overridden with the option `-rpccookiefile`. Default file permissions for the
cookie are "owner" (i.e. user read/writeable) via default application-wide file
umask of `0077`, but these can be overridden with the `-rpccookieperms` option.

This allows for running virtualcoind without having to do any manual configuration.

`conf`, `pid`, and `wallet` accept relative paths which are interpreted as
relative to the data directory. `wallet` *only* supports relative paths.

To generate an example configuration file that describes the configuration settings,
see [contrib/devtools/README.md](../contrib/devtools/README.md#gen-virtualcoin-confsh).

Paths
---------------------------------

### Linux

All three configurations assume several paths that might need to be adjusted.

    Binary:              /usr/bin/virtualcoind
    Configuration file:  /etc/virtualcoin/virtualcoin.conf
    Data directory:      /var/lib/virtualcoind
    PID file:            /var/run/virtualcoind/virtualcoind.pid (OpenRC and Upstart) or
                         /run/virtualcoind/virtualcoind.pid (systemd)
    Lock file:           /var/lock/subsys/virtualcoind (CentOS)

The PID directory (if applicable) and data directory should both be owned by the
virtualcoin user and group. It is advised for security reasons to make the
configuration file and data directory only readable by the virtualcoin user and
group. Access to virtualcoin-cli and other virtualcoind rpc clients can then be
controlled by group membership.

NOTE: When using the systemd .service file, the creation of the aforementioned
directories and the setting of their permissions is automatically handled by
systemd. Directories are given a permission of 710, giving the virtualcoin group
access to files under it _if_ the files themselves give permission to the
virtualcoin group to do so. This does not allow
for the listing of files under the directory.

NOTE: It is not currently possible to override `datadir` in
`/etc/virtualcoin/virtualcoin.conf` with the current systemd, OpenRC, and Upstart init
files out-of-the-box. This is because the command line options specified in the
init files take precedence over the configurations in
`/etc/virtualcoin/virtualcoin.conf`. However, some init systems have their own
configuration mechanisms that would allow for overriding the command line
options specified in the init files (e.g. setting `BITCOIND_DATADIR` for
OpenRC).

### macOS

    Binary:              /usr/local/bin/virtualcoind
    Configuration file:  ~/Library/Application Support/VirtualCoin/virtualcoin.conf
    Data directory:      ~/Library/Application Support/VirtualCoin
    Lock file:           ~/Library/Application Support/VirtualCoin/.lock

Installing Service Configuration
-----------------------------------

### systemd

Installing this .service file consists of just copying it to
/usr/lib/systemd/system directory, followed by the command
`systemctl daemon-reload` in order to update running systemd configuration.

To test, run `systemctl start virtualcoind` and to enable for system startup run
`systemctl enable virtualcoind`

NOTE: When installing for systemd in Debian/Ubuntu the .service file needs to be copied to the /lib/systemd/system directory instead.

### OpenRC

Rename virtualcoind.openrc to virtualcoind and drop it in /etc/init.d.  Double
check ownership and permissions and make it executable.  Test it with
`/etc/init.d/virtualcoind start` and configure it to run on startup with
`rc-update add virtualcoind`

### Upstart (for Debian/Ubuntu based distributions)

Upstart is the default init system for Debian/Ubuntu versions older than 15.04. If you are using version 15.04 or newer and haven't manually configured upstart you should follow the systemd instructions instead.

Drop virtualcoind.conf in /etc/init.  Test by running `service virtualcoind start`
it will automatically start on reboot.

NOTE: This script is incompatible with CentOS 5 and Amazon Linux 2014 as they
use old versions of Upstart and do not supply the start-stop-daemon utility.

### CentOS

Copy virtualcoind.init to /etc/init.d/virtualcoind. Test by running `service virtualcoind start`.

Using this script, you can adjust the path and flags to the virtualcoind program by
setting the BITCOIND and FLAGS environment variables in the file
/etc/sysconfig/virtualcoind. You can also use the DAEMONOPTS environment variable here.

### macOS

Copy org.virtualcoin.virtualcoind.plist into ~/Library/LaunchAgents. Load the launch agent by
running `launchctl load ~/Library/LaunchAgents/org.virtualcoin.virtualcoind.plist`.

This Launch Agent will cause virtualcoind to start whenever the user logs in.

NOTE: This approach is intended for those wanting to run virtualcoind as the current user.
You will need to modify org.virtualcoin.virtualcoind.plist if you intend to use it as a
Launch Daemon with a dedicated virtualcoin user.

Auto-respawn
-----------------------------------

Auto respawning is currently only configured for Upstart and systemd.
Reasonable defaults have been chosen but YMMV.
