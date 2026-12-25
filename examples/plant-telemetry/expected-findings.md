# Plant telemetry: expected findings

A judgement call, written to test the tool; another reviewer may rank these differently.

## A reviewer should find

1. Critical, T/S: Recipe service, Plant gateway and Line collector: recipe updates flow from the cloud to the PLCs, and the line collectors apply them without checking who published them; no second approval is decided.
2. Critical, T/E: Line collector software: built on a contractor's own laptop, copied by USB, not signed and not scanned, onto PCs that write to the PLCs.
3. Critical, E/S: Remote access jump host: reachable from the internet on remote desktop, one shared vendor account with a password, sessions not recorded; the plant firewall allows all traffic from the DMZ to the OT network.
4. High, E/T: Historian database: SQL Server 2012 and Windows Server 2012 R2 out of support, not encrypted, and all line collectors share one sysadmin login kept in code.
5. High, T/S: Line collector to PLC and Plant gateway to Line collector: not encrypted and no check of the caller; anyone on the OT network can send commands.
6. High, T/E: Line collectors and OT network: unlocked floor cabinets and contractors' own laptops on the OT network, nobody monitors it.
7. Medium, S/I: Site VPN: long-lived pre-shared key; the recipe service to plant gateway link relies on the VPN alone with no check of the caller.
8. Medium, R: HMI panels and operations: one shared login per line, plant logs stay on each machine, local administrator account for the DMZ.
9. Medium, D/T: Historian backups: written to a file share in the same plant DMZ, so ransomware there takes both.

## Should be asked

1. What happens on the lines if the VPN or the cloud is down, and can a recipe be rolled back locally?
2. Who can publish a recipe in the engineering dashboard, and are recipe changes recorded with the engineer's name?
3. Is the data lake backed up, and who may delete from it?
4. Which traffic does the plant firewall allow between the office network and the plant DMZ?
5. How is the gateway client certificate stored on the plant gateway, and how is it replaced?
