"""
Removes previously used OpenDKIM
"""

from cmdeploy.basedeploy import Deployer, package_manager, platform_packages


class OpendkimDeployer(Deployer):
    def install(self):
        package_manager().packages(
            name="Remove legacy OpenDKIM packages",
            packages=platform_packages("opendkim"),
            present=False,
        )

    def configure(self):
        """Removes OpenDKIM files"""

        self.remove_directory("/etc/opendkim")
        self.remove_file("/etc/dkimkeys/KeyTable")
        self.remove_file("/etc/dkimkeys/SigningTable")
        self.remove_file("/etc/dkimkeys/opendkim.txt")
        self.remove_file("/etc/dkimkeys/README.PrivateKeys")
        self.remove_directory("/var/spool/postfix/opendkim")
        self.remove_file("/etc/systemd/system/opendkim.service.d/10-prevent-memory-leak.conf")

    def activate(self):
        self.ensure_service(
            "opendkim.service",
            running=False,
            enabled=False,
        )
