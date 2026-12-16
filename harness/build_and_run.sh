#!/bin/bash
set -e
SRC=app/src/main/java/com/example/yaasmini/yaas
OUT=/root/.hermes/cache/scratch/yaas-mini-harness
mkdir -p $OUT
{
cat <<'HDR'
import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.regex.*;
import java.lang.reflect.*;
import java.math.*;
import java.net.*;
import java.lang.annotation.*;
import static java.lang.String.format;
import static java.lang.annotation.ElementType.METHOD;
import static java.lang.annotation.RetentionPolicy.RUNTIME;
import java.util.Map.Entry;
HDR
grep -v "^import " harness/Harness.java | sed "s/^public //"
for f in $SRC/XChaCha20Poly1305.java $SRC/Zstd.java $SRC/YarcDecoder.java $SRC/TarExtractor.java $SRC/YaaSModels.java; do
  grep -v "^package \|^import " $f | sed 's/^public //'
done
for f in StringBuilderWriter JSONParserConfiguration JSONArray JSONException JSONPointer JSONPointerException JSONPropertyIgnore JSONPropertyName JSONString JSONTokener JSONWriter JSONObject ParserConfiguration; do
  f=/root/.hermes/cache/scratch/yaas/json-java/src/main/java/org/json/$f.java
  grep -v "^package \|^import " "$f" | sed 's/^public //'
done
} > $OUT/all.java
cd $OUT
java all.java
