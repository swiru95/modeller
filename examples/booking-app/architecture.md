# Home repair booking: architecture reference

<!-- An invented system, to show a filled-in reference. Some things are left out on purpose. -->

## 1. Application and business context

Households book a repair visit, and technicians see their jobs for the day. A leak would expose home addresses and photos
of people's homes. An outage means technicians miss visits. One company runs it for its own customers, in the EU, under
GDPR.

### Users and external systems

Customers use a web app and sign in with a password.
Technicians use a mobile app and sign in with a password and a second factor.
Support staff sign in through the company single sign-on with MFA.
An external email service sends booking confirmations.

### Data

Bookings hold names, addresses and phone numbers. They are confidential personal data, stored in the bookings database.
Job photos are confidential and are stored in the photo store.

## 2. High-level architecture

![High-level architecture](images/high-level.png)

The web app and the technician app use the booking API.
The booking API keeps bookings in the bookings database and photos in the photo store, and publishes jobs to the job queue.
The notification worker consumes the job queue and calls the email service.

## 3. Infrastructure architecture

![Infrastructure architecture](images/infrastructure.png)

Everything runs in one AWS account.
The public subnet has a route to the internet. The private subnet and the data subnet have no route to the internet.
Only the load balancer is reachable from the internet.
AWS WAF runs in detection mode.

## 4. CI/CD architecture

![CI/CD architecture](images/cicd.png)

Developers change the code through pull requests in the GitHub repository.
GitHub Actions builds, tests and deploys the application.
The pipeline deploys with an AWS access key kept as a repository secret.
A team lead approves each release.
Container images are not signed.

| Credential | Used by | Lifetime | May do |
|---|---|---|---|
| AWS deploy access key | GitHub Actions deploy job | long-lived | |

## 5. Technical description

### Connections

| From | To | What is sent | Encryption | How the receiver checks the caller | What the caller may do |
|---|---|---|---|---|---|
| Web app | Booking API | bookings and photos | TLS | token | |
| Technician app | Booking API | jobs and photos | TLS | token | |
| Load balancer | Booking API | requests | plain HTTP | | |
| Booking API | Bookings database | bookings | | password | |
| Booking API | Photo store | job photos | | | |
| Booking API | Job queue | jobs | | cloud IAM | |
| Notification worker | Job queue | jobs | | | |
| Notification worker | Email service | confirmations | TLS | API key | |

The booking API keeps the database password in AWS Secrets Manager.

### Data stores and queues

| Store | Encryption at rest | Public | Backup |
|---|---|---|---|
| Bookings database | customer key | no | enabled |
| Photo store | provider key | no | |

A restore of the bookings database has never been tested.

### Services and functions

| Service | Input validation | Rate limiting | Secrets | Images | Security logging |
|---|---|---|---|---|---|
| Booking API | yes | no | secrets manager | scanned | application logs |
| Notification worker | | | | scanned | |

### Operations

Two engineers have administrator access to the AWS account through single sign-on with MFA.
CloudTrail is enabled for the account.

### Known gaps and open decisions

Who may read the job queue has not been decided.
