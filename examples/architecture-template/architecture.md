# <Application name>: architecture reference

<!--
Copy this folder, fill in this file and put your diagrams in images/ under the names used below (PNG or JPG; other
names work too if you change the links). Then give this one file to the decompose step: it reads the pictures with it.

- Write short, plain sentences, one fact each. A security fact from the text is kept only when the model can quote you.
- Use the same name for a component in every section and every diagram.
- Leave out what you do not know, and leave table cells empty. Never guess: what is missing becomes a question later.
- Tables are read by the tool itself, not by the model. In them, use the names from your diagrams and the words
  listed above each table. A cell it does not understand is reported, not guessed.
- "No" is an answer too: "The bucket is not encrypted" is worth writing.
- These comments are removed before a model sees the file. Write your answers outside them.
- No passwords, keys or tokens, in the text or in a screenshot.
-->

## 1. Application and business context

<!--
The name, what it does and who uses it. What would hurt if its data were stolen or changed, or the service stopped.
Whether several customers or tenants share it, which rules apply (GDPR, PCI DSS) and who owns it.
Who you think would attack it: outsiders, insiders, or somebody at a supplier.
-->

### Users and external systems

<!--
Everyone and everything that calls the application or is called by it: customers, staff, administrators, partners,
SaaS services. For people, say how they sign in and whether what they do is recorded so that they cannot deny it.
For partners and SaaS, what assurance you have about them (nothing, their own statement, a certification).
-->

### Data

<!--
For each kind of data: its name, where it is stored and, if you know: its classification (public, internal,
confidential or regulated), whether it holds personal, payment card, health or credential data, and how much the
business needs it to be there (low, medium, high or critical).
-->

## 2. High-level architecture

![High-level architecture](images/high-level.png)

<!--
A UML component diagram: the modules, what each one offers the others, and the actors and external systems around them.
Below it, one sentence for each module: what it does and which data it handles.
-->

## 3. Infrastructure architecture

![Infrastructure architecture](images/infrastructure.png)

<!--
A deployment diagram: accounts or subscriptions, networks, subnets, clusters and namespaces, and where each module runs.
Below it: what each box is (service or product), which subnets have a route to the internet, what is reachable from
the internet, and any firewall or WAF (does it block, or only detect? what does the firewall allow?).
Load balancers: TLS policy, access logs. Private endpoints: whether their policy restricts access. VPNs: pre-shared
key or certificates. Network flow logs.
Clusters: whether the Kubernetes API is public, how administrators sign in, audit logging, encryption of secrets,
whether the version is supported, whether pods can reach the node's metadata. Namespaces: network policies, outbound traffic.
Own premises: who can physically reach the equipment, and whether the devices that connect are managed.
-->

## 4. CI/CD architecture

![CI/CD architecture](images/cicd.png)

<!--
From source code to production: repository, build, tests and scans, registry, deployment.
Below it: who can change the code and the pipeline, who approves a release, which credentials the pipeline uses to
deploy, and whether images and packages are scanned and signed, and whether deployment refuses those that are not.

In the table, one row for each key or password that a pipeline or service uses.
- Lifetime: long-lived, short-lived
- May do: broad, least privilege
-->

| Credential | Used by | Lifetime | May do |
|---|---|---|---|

## 5. Technical description

<!-- Fill in the tables, one row each. Anything a table cannot say goes in sentences under it. -->

### Connections

<!--
One row for each call: who starts it and who receives it. A call that passes a load balancer can be one row from the
caller to the service, with a second row for the last link if it differs.
- Encryption: TLS, mutual TLS, VPN, not encrypted
- How the receiver checks the caller: not at all, shared secret, password, API key, token, mutual TLS, cloud IAM, SSO with MFA
- What the caller may do: anything, by role, fine grained
- Credential lifetime: long-lived, short-lived
-->

| From | To | What is sent | Encryption | How the receiver checks the caller | What the caller may do | Credential lifetime |
|---|---|---|---|---|---|---|

### Data stores and queues

<!--
- Encryption at rest: not encrypted, provider key, customer key
- Public: yes, no
- Who can connect: anyone, the network, callers only
- Backup: no, enabled, tested
- Deletion protection, Access logging, Change tracking: yes, no
- Who may send and read (queues): public, broad, least privilege
- Dead letter queue, Volume limit (queues): yes, no
-->

| Store | Encryption at rest | Public | Who can connect | Backup | Deletion protection | Access logging | Change tracking |
|---|---|---|---|---|---|---|---|

| Queue | Encryption at rest | Who may send and read | Dead letter queue | Volume limit |
|---|---|---|---|---|

### Services and functions

<!--
- Input validation: yes, partial, no
- Rate limiting, Tenant isolation: yes, no
- Repeated messages: idempotent, no
- Secrets: in code, environment variables, Kubernetes secret, secrets manager, no secrets
- Cloud identity: node role, static keys, broad role, least privilege role
- Images: none, scanned, signed and scanned
- Security logging: none, application logs, security events
-->

| Service | Input validation | Rate limiting | Repeated messages | Tenant isolation | Secrets | Cloud identity | Images | Security logging |
|---|---|---|---|---|---|---|---|---|

### Operations

<!--
Who administers the system, from where and with what sign-in; audit trail; where logs go, who reads them, whether they
are protected from deletion and whether anything raises an alert; who can read the secrets or use the keys.
-->

### Known gaps and open decisions

<!-- What you already know is missing or not decided yet. -->
