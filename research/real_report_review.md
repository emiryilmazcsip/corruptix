# Preliminary review of two full ASan reports

This is a source-line review of Qwen2.5-Coder 7B output supplied from a Windows PowerShell run of Corruptix v0.5.3. The user captured each AI response and its cited evidence from the same run. Both analyses returned `accepted` with no validation issues. This is a smoke review, not an independently labeled dataset or an accuracy estimate. The exact Ollama model digest, quantization, and hardware measurements were not recorded.

The input reports are public: [VEdit use-after-free](https://github.com/HaroldZ32/VEdit/blob/main/evidence/search-uaf/02-before-red-asan.log) and [SimpleITK heap-buffer-overflow](https://github.com/sdnewhop/dicom/blob/master/reports/SimpleITK/data/heap-buffer-overflow-asan.log). Local downloaded copies used for line inspection had SHA-256 values `95f2d514cb3059ef89025df69b6e1b33530cda87489f74764888de58af8f3628` and `73f57c38bd9dc342999670a5489e9694f7477cf0d777f75993d9fc9fc1941e65`, respectively. The Windows run did not include artifact hashes in the pasted review packet, so these hashes describe the local copies, not a verified match to the user's files. No third-party raw logs are stored in this repository.

| Report | AI classification | Cited typed facts | Missing information |
| --- | --- | --- | --- |
| VEdit | `heap-use-after-free` | `READ` and size `1` cite line 20; access-frame function `std::__atomic_base<bool>::load(std::memory_order) const` cites line 21 | `reproducer` |
| SimpleITK | `heap-buffer-overflow` | `WRITE` and size `524288` cite line 3; access-frame function `__asan_memcpy` cites line 4 | `reproducer` |

The cited values match the displayed source lines. Corruptix also checked the cited evidence IDs and frame roles before accepting the responses. The VEdit summary, “The program attempted to read from a memory address that had already been freed,” restates the ASan category and access observation. The report contains allocation and free stacks, which the model did not incorrectly mark as missing. It does not establish the application-level cause or a remediation.

The SimpleITK summary, “Unverified hypothesis: A heap buffer overflow occurs due to a write of size 524288 bytes,” matches the reported category and write size. “Due to” suggests a causal explanation that the cited facts do not establish. The `__asan_memcpy` frame records the intercepted copy operation; it does not identify the faulty source calculation or prove that the interceptor caused the defect. A safer summary would say: “ASan reports a heap-buffer-overflow during a 524288-byte WRITE.” The report includes an allocation stack, so its absence was not claimed.

These two accepted responses show that typed fact and citation validation worked for the observed runs. They do not verify the free-text summaries, establish root cause, or measure model reliability. The next research step is a rights-cleared, independently labeled real-report collection with fixed development and held-out splits. Human reviewers should assess claim support and summaries without seeing the model's acceptance status, record disagreements, and keep the evaluation split frozen before prompt changes.
