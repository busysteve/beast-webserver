#!/bin/sh
printf 'Content-Type: text/plain; charset=utf-8\r\n\r\n'
printf 'Method: %s\nSite: %s\nQuery: %s\n' "$REQUEST_METHOD" "$SERVER_NAME" "$QUERY_STRING"
if [ "$CONTENT_LENGTH" -gt 0 ]; then
    printf 'Body:\n'
    cat
fi
