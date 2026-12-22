#!/bin/bash
# usage: ./build_opflex.sh <docker-reg> <docker-tag> <docker-build-args>
set -x

OPFLEX_BRANCH=kmr2-5.2.7
DOCKER_HUB_ID=$1
DOCKER_TAG=$2
BUILDARG=$3
[ -z "$DOCKER_HUB_ID" ] && DOCKER_HUB_ID=
[ -z "$DOCKER_TAG" ] && DOCKER_TAG=
[ -z "$BUILDARG" ] && BUILDARG=
export DOCKER_HUB_ID
export DOCKER_TAG
export BUILDARG

SECOPT=
export SECOPT

DOCKER_DIR=docker/travis

OPFLEX_DIR=.
export OPFLEX_DIR

# Determine build phase: prioritize GHA_OPFLEX_BUILD_PHASE if set, otherwise use TRAVIS_TAG parsing
if [[ -n "${GHA_OPFLEX_BUILD_PHASE:-}" ]]; then
  # GitHub Actions build: explicit phase passed as environment variable
  case "${GHA_OPFLEX_BUILD_PHASE}" in
    base)
      BUILD_BASE=true
      ;;
    runtime)
      BUILD_BASE=false
      ;;
    *)
      echo "ERROR: GHA_OPFLEX_BUILD_PHASE must be 'base' or 'runtime', got '${GHA_OPFLEX_BUILD_PHASE}'" >&2
      exit 1
      ;;
  esac
else
  # Travis CI build: derive phase from tag name
  if [[ "${TRAVIS_TAG}" == *"opflex-build-base"* ]]; then
    BUILD_BASE=true
  else
    BUILD_BASE=false
  fi
fi

set -Eeuxo pipefail
if [[ "${BUILD_BASE}" == true ]]; then
    echo "starting opflex-base build"
    base_build=(docker build $BUILDARG $SECOPT -t "$DOCKER_HUB_ID/opflex-build-base:$DOCKER_TAG"
        -f "$DOCKER_DIR/Dockerfile-opflex-build-base" .)
    if [[ "${GITHUB_ACTIONS:-false}" == true ]]; then
        "${base_build[@]}"
    else
        "${base_build[@]}" &> /tmp/opflex-build-base.log &
        while [ ! -f /tmp/opflex-build-base.log ]; do sleep 10; done
        tail -f /tmp/opflex-build-base.log | awk 'NR%100-1==0' &
        while [[ "$(pgrep -x 'docker' 2> /dev/null)" != '' ]]; do sleep 60; done
    fi
else
    echo "starting opflex build"
    #docker push $DOCKER_HUB_ID/opflex-build-base:$DOCKER_TAG
    #docker pull quay.io/noirolabs/opflex-build-base:sumit-kmr2-test
    OPFLEX_BASE_BUILD_ARGS=()
    PREPARED_RUNTIME_INPUT=false
    BASE_IMAGE_REF="$DOCKER_HUB_ID/opflex-build-base:$DOCKER_TAG"
    if [[ "${GITHUB_ACTIONS:-false}" == "true" && "${CI_EVIDENCE_MODE:-}" == "prepared-v1" ]]; then
      # Prepared builds must use an explicit phase and immutable base input.
      [[ "${GHA_OPFLEX_BUILD_PHASE:-}" == runtime ]] || {
        echo "Prepared runtime input requires the runtime phase" >&2
        exit 1
      }
      [[ "${EXPECTED_OPFLEX_BASE_DIGEST:-}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
        echo "Invalid expected opflex-build-base digest" >&2
        exit 1
      }
      [[ -n "${CI_ARTIFACT_DIR:-}" ]] || {
        echo "CI_ARTIFACT_DIR is required in prepared mode" >&2
        exit 1
      }
      mkdir -p "${CI_ARTIFACT_DIR}"
      BASE_IMAGE_REF="$DOCKER_HUB_ID/opflex-build-base@${EXPECTED_OPFLEX_BASE_DIGEST}"
      OPFLEX_BASE_BUILD_ARGS=(--build-arg "OPFLEX_BUILD_BASE_IMAGE=${BASE_IMAGE_REF}")
      PREPARED_RUNTIME_INPUT=true
    fi
    docker pull "${BASE_IMAGE_REF}"
    if [[ "${PREPARED_RUNTIME_INPUT}" == true || "${GHA_OPFLEX_BUILD_PHASE:-}" == runtime ]]; then
      [[ "${EXPECTED_OPFLEX_BASE_DIGEST:-}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
        echo "Invalid expected opflex-build-base digest" >&2; exit 1;
      }
      ACTUAL_BASE_DIGEST="$(docker image inspect \
        --format='{{range .RepoDigests}}{{println .}}{{end}}' "${BASE_IMAGE_REF}" \
        | awk -v prefix="${DOCKER_HUB_ID}/opflex-build-base@" \
          'index($0, prefix) == 1 {print substr($0, length(prefix) + 1)}')"
      [[ "${ACTUAL_BASE_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ && \
         "${ACTUAL_BASE_DIGEST}" == "${EXPECTED_OPFLEX_BASE_DIGEST}" ]] || {
        echo "Pulled base digest differs from the approved input" >&2; exit 1;
      }
      if [[ "${PREPARED_RUNTIME_INPUT}" == true ]]; then
        printf 'opflex_build_base_ref=%s\nopflex_build_base_digest=%s\n' \
          "${BASE_IMAGE_REF}" "${ACTUAL_BASE_DIGEST}" \
          > "${CI_ARTIFACT_DIR}/opflex-build-base-input.txt"
      fi
    fi

    pushd $OPFLEX_DIR/genie
    mvn compile exec:java
    popd

    pushd $OPFLEX_DIR
    cd ..
    tar cvfz opflex.tgz opflex
    cp opflex.tgz opflex/
    popd

    runtime_build=(docker build $BUILDARG ${OPFLEX_BASE_BUILD_ARGS[@]+"${OPFLEX_BASE_BUILD_ARGS[@]}"}
        --build-arg "DOCKER_HUB_ID=$DOCKER_HUB_ID" --build-arg "DOCKER_TAG=$DOCKER_TAG" $SECOPT
        -t "$DOCKER_HUB_ID/opflex-build:$DOCKER_TAG" -f "$DOCKER_DIR/Dockerfile-opflex-build" "$OPFLEX_DIR")
    if [[ "${GITHUB_ACTIONS:-false}" == true ]]; then
        "${runtime_build[@]}"
    else
        "${runtime_build[@]}" &> /tmp/opflex-build.log &
        while [ ! -f /tmp/opflex-build.log ]; do sleep 10; done
        tail -f /tmp/opflex-build.log | awk 'NR%100-1==0' &
        while [[ "$(pgrep -x 'docker' 2> /dev/null)" != '' ]]; do sleep 60; tail -n 2 /tmp/opflex-build.log; done
    fi

    ################## Copy everything from build into host ###############
    rm -Rf build/opflex/dist
    mkdir -p build/opflex/dist
    mkdir -p build/opflex/dist/agent
    mkdir -p build/opflex/dist/server
    mkdir -p build/opflex/dist/usr/local/lib64
    id=$(docker create $DOCKER_HUB_ID/opflex-build:$DOCKER_TAG)
    docker cp -L $id:/usr/local/lib64 build/opflex/dist/usr/local
    docker rm -v $id

    docker run $DOCKER_HUB_ID/opflex-build:$DOCKER_TAG tar -c -C /usr/local \
        bin/opflex_agent bin/gbp_inspect bin/mcast_daemon bin/opflex_server \
        | tar -x -C build/opflex/dist
    docker run -w /usr/local $DOCKER_HUB_ID/opflex-build:$DOCKER_TAG /bin/sh -c 'find lib \(\
             -name '\''libopflex*.so*'\'' -o \
             -name '\''libmodelgbp*so*'\'' -o \
             -name '\''libopenvswitch*so*'\'' -o \
             -name '\''libsflow*so*'\'' -o \
             -name '\''libprometheus-cpp-*so*'\'' -o \
             -name '\''libgrpc*so*'\'' -o \
             -name '\''libproto*so*'\'' -o \
             -name '\''libre2*so*'\'' -o \
             -name '\''libupb*so*'\'' -o \
             -name '\''libabsl*so*'\'' -o \
             -name '\''libssl*so*'\'' -o \
             -name '\''libcrypto*so*'\'' -o \
             -name '\''libaddress_sorting*so*'\'' -o \
             -name '\''libgpr*so*'\'' -o \
             -name '\''libofproto*so*'\'' \
             \) ! -name '\''*debug'\'' \
            | xargs tar -c ' \
        | tar -x -C build/opflex/dist
    docker run -w /usr/local $DOCKER_HUB_ID/opflex-build:$DOCKER_TAG /bin/sh -c 'find lib \(\
             -name '\''libopflex*.so*'\'' -o \
             -name '\''libmodelgbp*so*'\'' -o \
             -name '\''libopenvswitch*so*'\'' -o \
             -name '\''libsflow*so*'\'' -o \
             -name '\''libprometheus-cpp-*so*'\'' -o \
             -name '\''libofproto*so*'\'' \
             \) ! -name '\''*debug'\'' \
            | xargs tar -c ' \
        | tar -x -C build/opflex/dist/agent
    docker run -w /usr/local $DOCKER_HUB_ID/opflex-build:$DOCKER_TAG /bin/sh -c 'find lib \(\
             -name '\''libopflex*.so*'\'' -o \
             -name '\''libmodelgbp*so*'\'' -o \
             -name '\''libprometheus-cpp-*so*'\'' -o \
             -name '\''libgrpc*so*'\'' -o \
             -name '\''libproto*so*'\'' -o \
             -name '\''libre2*so*'\'' -o \
             -name '\''libupb*so*'\'' -o \
             -name '\''libabsl*so*'\'' -o \
             -name '\''libssl*so*'\'' -o \
             -name '\''libcrypto*so*'\'' -o \
             -name '\''libaddress_sorting*so*'\'' -o \
             -name '\''libgpr*so*'\'' \
             \) ! -name '\''*debug'\'' \
            | xargs tar -c ' \
        | tar -x -C build/opflex/dist/server
    docker run -w /usr/local $DOCKER_HUB_ID/opflex-build:$DOCKER_TAG /bin/sh -c \
      'find lib bin -name '\''*.debug'\'' | xargs tar -cz' \
       > opflex-debuginfo.tar.gz
    cp $DOCKER_DIR/launch-opflexagent.sh build/opflex/dist/bin/
    cp $DOCKER_DIR/launch-mcastdaemon.sh build/opflex/dist/bin/
    cp $DOCKER_DIR/launch-opflexserver.sh build/opflex/dist/bin/
    cp $DOCKER_DIR/Dockerfile-opflex build/opflex/dist/
    cp $DOCKER_DIR/Dockerfile-opflexserver build/opflex/dist/
    mkdir build/opflex/dist/licenses
    cp $DOCKER_DIR/../licenses/* build/opflex/dist/licenses

    #######################################################################################
    docker build $BUILDARG -t $DOCKER_HUB_ID/opflex:$DOCKER_TAG -f ./build/opflex/dist/Dockerfile-opflex build/opflex/dist
fi
