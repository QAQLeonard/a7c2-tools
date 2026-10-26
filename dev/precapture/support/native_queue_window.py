"""Offline candidate for the target queue's 32-bit rolling-window compare.

Returns one exact instruction window, never installs it. Modular ordering
requires a continuous clock and frame ages below 2**31 ticks. It cannot
qualify clock resets, exposure timing, physical retention or boot safety.
"""
OFFSET = 0x372390
# cmp oldest, (newest - milliseconds * 2000); bhs retained
SOURCE = bytes.fromhex('88420fd2')
TARGET = bytes.fromhex('88420fd5')  # same subtraction; bpl retained


def window(original, current):
    begin = OFFSET - 2
    if original[begin:begin + 4] != SOURCE or current[begin:begin + 4] != SOURCE:
        raise ValueError('Exact original native queue compare required')
    return begin, SOURCE, TARGET
