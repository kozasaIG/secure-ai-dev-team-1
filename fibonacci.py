def fibonacci(n: int) -> list[int]:
    """Return the first n numbers in the Fibonacci sequence.

    The sequence starts with 0, 1. For example, fibonacci(7) returns
    [0, 1, 1, 2, 3, 5, 8].
    """
    if n < 0:
        raise ValueError("n must be non-negative")

    sequence: list[int] = []
    a, b = 0, 1
    for _ in range(n):
        sequence.append(a)
        a, b = b, a + b
    return sequence
