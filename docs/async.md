# Using the redactor from asyncio

Each call has an async twin: `aredact`, `afind` and `aredact_with_findings`. They return exactly what `redact`, `find` and `redact_with_findings` return for the same text.

```python
clean = await redactor.aredact(text)
```

## The worker thread

An async call runs the whole pipeline in one worker thread through `asyncio.to_thread`, with the stages in pipeline order. The event loop never runs a stage, so a slow model never blocks your other tasks. Several concurrent calls run in parallel as far as the stages release the GIL while they work.

There are no async stages. Rules and in-process models share one synchronous protocol, and a stage that calls a remote service does its blocking I/O in the worker thread.

One redactor may serve any number of tasks and threads at once whenever its stages allow it: the redactor itself is immutable after construction and keeps the state of each call local.

## Errors

An exception from the pipeline reaches you from the awaited call unchanged. A failing stage raises `StageError`, exactly as in a synchronous call.

## Cancellation and your own timeout

The library sets no time limit: it never refuses, cuts short or times out a text. When your service needs a bound, put one around the call:

```python
import asyncio

async with asyncio.timeout(5):
    clean = await redactor.aredact(text)
```

When the timeout expires, `asyncio.timeout` cancels the awaited call and raises `TimeoutError` as the block exits. When something else cancels your task, the awaited call raises `CancelledError`, which passes through `asyncio.timeout` unchanged, so an `except TimeoutError` does not catch it. In both cases a thread cannot be interrupted, so the worker finishes the computation it is running and its result is thrown away. No partial text is ever returned.
