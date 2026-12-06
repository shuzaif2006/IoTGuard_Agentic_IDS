# Local IoT Security Knowledge

## Denial of service and botnets
Compromised IoT devices may be used to generate bursts of traffic against a target or participate in a botnet. Elevated packet or byte rates can be evidence to investigate, but updates, retries, and workload changes can also increase traffic. Confirm destinations, duration, and the device's role before inferring malicious flooding.

## Destination scanning
A device contacting many new hosts or ports may be probing a network, but inventory discovery, cloud service changes, and configuration errors can create similar patterns. Compare with the expected communication profile and corroborate with connection outcomes and timestamps.

## Credential guessing
Repeated authentication failures may indicate password guessing or a stale service credential. Confirm whether the device exposes an authentication service and correlate failures with source addresses and account lockout events.

## Data exfiltration
Unusually high outbound bytes or a new external destination may indicate data transfer. This traffic summary does not reveal payload content. Consider firmware updates, cloud backups, and normal video uploads as alternative explanations; inspect authorized gateway or endpoint logs for confirmation.

## Camera compromise and video integrity
Unauthorized camera access can expose live or recorded footage, change device configuration, disable monitoring, or repurpose the camera for network attacks. These events do not necessarily change the scene shown in the video. Determining whether frames or recordings were altered requires media-stream inspection or integrity evidence. IoTGuard analyzes flow summaries only and cannot determine whether video content was changed.

## Safe incident response
Treat model alerts as leads, not confirmed incidents. Preserve logs, identify the affected device, compare behavior with an approved baseline, and have a human operator validate the finding. Do not isolate a device or change production network settings based only on this prototype.
