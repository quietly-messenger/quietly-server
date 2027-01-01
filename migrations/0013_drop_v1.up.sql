-- Protocol v1 is gone, and its accounts cannot be carried over: their keys do
-- not meet what v2 asks for. Make a backup before this migration if you want to
-- keep anything (docs/OPERATING.md).

DROP TABLE delivery_receipts, prekey_issuances, messages, one_time_prekeys, username_holds, devices, users;
