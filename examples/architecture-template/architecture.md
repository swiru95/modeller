# <Application name>: architecture reference

<!--
Copy this folder, fill in this file and put your diagrams in images/ under the names used below (PNG or JPG; other
names work too if you change the links). Then give this one file to the decompose step: it reads the pictures with it.

- Write short, plain sentences, one fact each. A security fact from the text is kept only when the model can quote you.
- Use the same name for a component in every section and every diagram.
- Leave out what you do not know. Never guess: what is missing becomes a question later.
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
deploy (long-lived or short-lived, and what they may do), and whether images and packages are scanned and signed, and
whether deployment refuses those that are not.
-->

## 5. Technical description

### Connections

<!--
For each call: who starts it, who receives it and what is sent. Then, if you know:
- encrypted with TLS, mutual TLS or a VPN, or not encrypted
- how the receiver checks who is calling: not at all, a shared secret, a token, mutual TLS, cloud IAM,
  or single sign-on with MFA
- what the caller is allowed to do, and where that is enforced
- if it uses a password or token, how long that stays valid
-->

### Data stores and queues

<!--
For each: encryption at rest and who owns the key; whether it is public; which sources can connect; who may send or
read messages; backups and whether a restore was tested; deletion protection; access logging; whether you can tell who
changed a record; who administers it. For queues: where failed messages go, and any limit on volume.
-->

### Services and functions

<!--
For each: input validation; rate limiting; what it does with a repeated message; how one tenant is kept from
another's data; where it keeps passwords and keys; which cloud identity it uses and what that identity may do; which
security events it logs. For containers: the Pod Security Standard. Whether abuse of the business process was thought through.
-->

### Operations

<!--
Who administers the system, from where and with what sign-in; audit trail; where logs go, who reads them, whether they
are protected from deletion and whether anything raises an alert; who can read the secrets or use the keys.
-->

### Known gaps and open decisions

<!-- What you already know is missing or not decided yet. -->
