#!/usr/bin/env python3

import statistics as stats
import math
import sys

bits = 128
plaintexts = 1000
samples = bits * plaintexts

confidence = 0.975


filename = (
  sys.argv[1]
  if len(sys.argv) >= 2
  else "hmdist_samples.bin"
)

# load the samples
with open(filename, 'rb') as f:
  data = f.read()
if len(data) != samples:
  raise ValueError(f"Expected {samples}, got {len(data)}")
view = memoryview(data)

print("plaintexts:          ", plaintexts)
print("bit flip samples:    ", samples)
print()

# overall stats
mean = stats.mean(view)
median = stats.median(view)
stdev = stats.stdev(view)

print("mean HD:             ", mean)
print("median HD:           ", median)
print("stdev.:              ", stdev)
print()


# calculate average per plaintext
# (every 128 bytes is a separate plaintext)
ptext_means = []

for i in range(plaintexts):
  start = i * bits
  end = start + bits
  ptext_means.append(
      stats.mean(view[start:end]))

ptext_stdev = stats.stdev(ptext_means)
std_error = ptext_stdev / math.sqrt(plaintexts)

# TODO: use Student's t
z_critical = stats.NormalDist().inv_cdf(
        (1 + confidence) / 2)
margin = std_error * z_critical

ci_low = mean - margin
ci_high = mean + margin

print("stdev ptext means:   ", ptext_stdev)
print("std. error:          ", std_error)
print(
  f"{confidence * 100:.1f}% conf. CI:       "
  f"[{ci_low:.2f}, {ci_high:.2f}]"
)
print()

print("min HD:              ", min(view))
print("max HD:              ", max(view))
