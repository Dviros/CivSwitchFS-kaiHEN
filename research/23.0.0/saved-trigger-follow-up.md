# Civ7 saved-trigger follow-up on one 23.0.0 console

After the manual FS acquisition recorded in this directory, the owner
installed a split Civ7 save trigger. It evaluates the same one-attempt,
reservation-first FS acquisition, then reads kaiHEN's second stage from SD
only if a promoted FS session was retained.

On three separate cold boots, the first two attempts ended without a
retained session; the third reached kaiHEN 20261201.1 and a live FS Remote
session. No source, worker schedule, SD payload, or descriptor changed
between those boots. The successful boot's complete on-screen log was not
captured, but the later live HEN/FS session corroborates the success path.

In the photographed second miss, all seven alias-copy steps completed, but
candidate-cache readback still contained the original bytes. The chain
skipped the memory search, checked cleanup on a fresh storage, and reported
`STATE IS SAFE TO POWER OFF`. Completion of the copy steps alone therefore
does not establish a usable alias. The first miss lacks a complete
pre-verdict log. These three selected boots do not estimate a success rate
or support first-attempt reliability.

The save trigger is an entry point, not persistent FS privilege: each cold
boot still runs the FS race and must qualify cache readback before HEN
starts. This follow-up contains no save image, firmware dump, console keys,
or network credential.
