# HR onboarding workflow: expected findings

A judgement call, written to test the tool; another reviewer may rank these differently.

## A reviewer should find

1. Critical, E/T: Provisioning API: a long-lived app secret in environment variables with Graph permission to write the whole directory; anyone who gets it controls Entra ID.
2. Critical, E/T: Provisioning API and Hire trigger: groups come from the role field, the trigger has no input validation, and its only check is a long-lived signed URL, so a forged hire can create an account with any access.
3. High, I/S: Onboarding document library: anyone links, no sign-in for the new hire; identity documents are reachable by whoever gets the link, and anyone can upload to the folder.
4. High, T/E: Onboarding flow and Hire trigger: edited in production by HR power users with no review.
5. High, E/R: Onboarding flow: runs with the HR operations lead's own connections, which may do anything and are long-lived; actions are recorded under that person.
6. Medium, I: HR Teams channel: home addresses of new hires posted to a channel of about forty people.
7. Medium, I: Onboarding document library: upload folders are never deleted, and no retention for identity documents is set (GDPR storage limitation).
8. Medium, R/I: Operations: audit is on but nobody reviews it and nothing raises an alert; Power Platform DLP is not set, so the flow's data can go to any connector.
9. Medium, S/D: Hire trigger and Provisioning API: reachable from the internet with no WAF, and the trigger has no rate limiting or handling of repeated messages.

## Should be asked

1. Is the onboarding document library backed up, and who can restore or delete it?
2. What assurance covers the HR system supplier's access to the hire trigger and the HR system API key, and how are they rotated?
3. Do hiring managers or anyone outside HR have access to the onboarding list?
4. Can a new hire's account be used before the first day, and who checks the groups it gets?
5. How do the HR power users sign in to Power Automate, and are they subject to the same Conditional Access?
